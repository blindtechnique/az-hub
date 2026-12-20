#!/usr/bin/python3
"""Local administration. All mutable data belongs exclusively to az-vless."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

import access_policy as access
import android_profile
import disconnect
import feed as delivery
import options
import network as net
import online
import upstream
import profiles as p
import subscription_port
import service_files
from service_files import durable, point, write
import management_plan
import subscription_links
import units
from management_cli import parser
from restore_policy import (restore_report as restore_report, restores_client as restores_client,
                            prepare_snapshot, review_restore, withdrawn)

# Keep the public functions used by the CLI, restore tools and older integrations.
SUBSCRIPTIONS = subscription_links.SUBSCRIPTIONS
LINK_KEYS = subscription_links.LINK_KEYS
encode = subscription_links.encode
mobile_path = subscription_links.mobile_path
happ_az_path = subscription_links.happ_az_path
published_links = subscription_links.published_links
app_link = subscription_links.app_link
app_groups = subscription_links.app_groups
restrict_modes = subscription_links.restrict_modes
restrict_feeds = subscription_links.restrict_feeds
connection_pages = subscription_links.connection_pages
mobile_feed = subscription_links.mobile_feed
ng_vpn = subscription_links.ng_vpn
ng_xhttp_feed = subscription_links.ng_xhttp_feed
profile_options = subscription_links.profile_options
device_ref = subscription_links.device_ref
protect_subscriptions = subscription_links.protect_subscriptions

ETC = Path(units.ETC)
STATE = ETC / "state.json"
SERVER = ETC / "server.json"
FEED = ETC / "feed.json"
CURRENT = Path(units.ROOT)
CTL = Path(units.CTL)
UNIT = Path("/etc/systemd/system")
XR = CURRENT / "xray"
SRC = Path(__file__).resolve().parent
FILES = ("manage.py", "management_cli.py", "management_plan.py", "service_files.py", "restore_policy.py", "access_policy.py", "subscription_links.py", "amnezia.py", "profiles.py", "network.py", "units.py", "feed.py", "ports.py", "probe.py", "upstream.py",
         "android_profile.py", "singbox.py", "options.py", "disconnect.py", "setup_vless.py", "online.py", "entry.py",
         "subscription_port.py", "subscription-tls.conf.in", "connect.html", "lean-qr.js", "page_style.py", "https_socket.py")
CORE = "az-vless.service"
NETWORK = "az-vless-net.service"
ENTRY = "az-vless-entry.socket"
PROXY = "az-vless-entry.service"
SUB = "az-vless-feed.socket"
TIMER = "az-vless-sync.timer"
CONFIRM = Path("/run/az-vless-confirm")


def system(*args):
    return net.run("systemctl", *args)


def live(name, *, timeout=None):
    return subprocess.run(["systemctl", "is-active", "--quiet", name], timeout=timeout).returncode == 0


def read():
    c = json.loads(STATE.read_bytes())
    p.validate(c)
    return c


def check_dns_unit():
    path = UNIT / units.DNS
    p.require(not path.is_symlink() and (not path.exists() or
              (path.is_file() and path.read_bytes().startswith(units.DNS_OWNER.encode()))),
              "Чужой файл службы " + units.DNS)


def check_install_role():
    if "AZ_HUB_JOB_ROLE" in os.environ:
        sys.path.insert(0, str(SRC.parent / "overlay/bin"))
        try:
            from az_job_limits import check_manager
            check_manager()
        finally:
            sys.path.pop(0)


def prepare_dns():
    # Only the binary package. Never install or enable the host dnsmasq service.
    check_dns_unit()
    binary = "/usr/sbin/dnsmasq"
    if not Path(binary).is_file():
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="l")
        for args in (["update"], ["install", "-y", "--no-remove", "--no-install-recommends", "dnsmasq-base"]):
            check_install_role()
            subprocess.run(["apt-get", *args], env=env, check=True, stdout=sys.stderr, timeout=300)
    net.run(binary, *units.DNS_ARGS, "--test")


def stage(binary, digest):
    binary = Path(binary).read_bytes()
    p.require(hashlib.sha256(binary).hexdigest() == digest.lower(), "SHA-256 Xray не совпадает")
    check_install_role()
    prepare_dns()
    check_install_role()
    files = {f: (SRC / f).read_bytes() for f in FILES}
    files["xray"] = binary
    # Capability belongs to this immutable release. Rollback switches it with Xray.
    if digest.lower() == disconnect.BINARY:
        # This upstream revision dropped the vnext client JSON used by installed
        # apps. Validate exported files with the pinned client, never run it as a service.
        for candidate in (CURRENT/"client-check", XR):
            if candidate.is_file():
                validator = candidate.read_bytes()
                if hashlib.sha256(validator).hexdigest() == disconnect.CLIENT:
                    break
        else:
            import setup_vless
            with tempfile.TemporaryDirectory() as tmp:
                validator = setup_vless.download(Path(tmp)).read_bytes()
            p.require(hashlib.sha256(validator).hexdigest() == disconnect.CLIENT, "Проверьте версию валидатора")
        files["client-check"] = validator
        files["disconnect.sha256"] = (disconnect.BINARY + "\n").encode()
    CURRENT.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    CURRENT.parent.chmod(0o755)
    release = Path(tempfile.mkdtemp(prefix="release-", dir=CURRENT.parent))
    for f, data in files.items():
        write(release / f, data, 0o755 if f in ("manage.py", "xray", "client-check") else 0o644)
    release.chmod(0o755)
    durable(release)
    net.run(release / "xray", "version")
    return release


def keypair(binary):
    keys = dict(line.split(":", 1) for line in net.run(binary, "x25519").splitlines() if ":" in line)
    return dict(private=keys["PrivateKey"].strip(), public=keys["Password (PublicKey)"].strip())


def initial(args, binary):
    return dict(version=1, host=args.host, port=args.port, sni=args.sni, base=args.base.rstrip("/"),
                **keypair(binary), subscription_key=secrets.token_hex(32), sid=secrets.token_hex(8), users={})


def check(binary, cfg):
    if any("vnext" in outbound.get("settings", {}) for outbound in cfg.get("outbounds", [])):
        sibling = Path(binary).with_name("client-check")
        if sibling.with_name("disconnect.sha256").is_file():
            binary = sibling
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.json"
        write(path, encode(cfg))
        net.run(binary, "run", "-test", "-c", path)


def rotate_keys(c, now):
    # Pre-upgrade URLs were HMACs keyed by the REALITY private key. Preserve
    # only their final opaque suffixes, never the retired private key.
    if "subscription_key" not in c:
        for user in c["users"].values():
            user["legacy_links"] = {t: mobile_path(c, user, t).lstrip("/").rsplit("-", 1)[-1]
                                    for t in LINK_KEYS}
        c["subscription_key"] = secrets.token_hex(32)
    c.update(keypair(XR))
    if c.get("key_days"):
        c["key_due"] = now + c["key_days"] * 86400
    p.validate(c)


def subscriptions(c, name, happ="az", *, vpn_only=False, xhttp=None, tls=False, v2rayng="az"):
    if xhttp is None and not vpn_only:
        tls = tls or p.primary(c) == "tls"
        xhttp = p.primary(c) == "xhttp"
    xhttp = xhttp or tls
    p.require(v2rayng == "az" or (xhttp and v2rayng in ("both", "vpn") and happ == "az"),
              "Для полной подписки v2rayNG выберите XHTTP Reality или XHTTP TLS")
    p.require(xhttp or c["port"], "TCP Reality выключен")
    if xhttp:
        p.require(c.get("tls_port" if tls else "xhttp_port") and not vpn_only, "Нужен включённый XHTTP и подписка Happ или v2rayNG")
    user = c["users"][name]
    p.require(p.active(user), "Проверьте паузу в карточке, срок и лимит трафика")
    if not c["base"]:
        return {}
    published = json.loads(FEED.read_bytes())
    return published_links(c, user, published, happ, vpn_only, xhttp, tls, v2rayng)


def page_link(c, name, scope):
    policy = Path("/etc/az-hub/page.json")
    if policy.exists() and not json.loads(policy.read_bytes()).get("enabled"):
        return {}
    user = c["users"][name]
    p.require(p.active(user), "Проверьте паузу в карточке, срок и лимит трафика")
    if not c["base"]:
        return {}
    path = mobile_path(c, user, "page-" + scope)
    if path not in json.loads(FEED.read_bytes()).get("pages", {}):
        return {}
    return {"page": p.advertised(c)["base"] + path}


def binding_snapshot(c, folder=delivery.BINDINGS):
    import copy
    saved = copy.deepcopy(c)
    for user in saved["users"].values():
        rule = user.get("device_binding")
        if rule:
            path = folder / rule["nonce"]
            if "digest" not in rule and path.exists():
                digest = path.read_text()
                p.require(re.fullmatch("[a-f0-9]{64}", digest), "Повреждена привязка устройства")
                rule["digest"] = digest
    return saved


def forward_hwid():
    # Existing managed sites include this folder in the subscription location only.
    if not options.MANAGED.exists():
        return
    p.require(b"include /etc/az-subscription/guard/*.conf;" in subscription_port.SITE.read_bytes(),
              "Обновите HTTPS подписки для передачи X-HWID")
    guard = Path("/etc/az-subscription/guard/hub-device.conf")
    content = b"proxy_set_header X-HWID $http_x_hwid;\n"
    if guard.exists():
        p.require(guard.read_bytes() == content, "Проверьте настройку передачи X-HWID")
        return
    guard.parent.mkdir(mode=0o700, exist_ok=True)
    write(guard, content)
    try:
        net.run("nginx", "-t")
        system("reload", "nginx")
    except Exception:
        guard.unlink(missing_ok=True)
        raise

def build(c, nets, binary, verify=True):
    p.validate(c)
    server = p.server(c)
    if verify:
        check(binary, server)
    feed = {}
    sample = next((u for u in c["users"].values() if p.active(u)), None) or p.new_user()
    if verify:
        for mode in p.MODES:
            if c["port"]:
                check(binary, p.client(c, sample, mode, nets))
            if c.get("xhttp_port"):
                check(binary, p.xhttp_profile(p.client(c, sample, mode, nets), c["xhttp_port"]))
            if c.get("tls_port"):
                check(binary, p.xhttp_profile(p.client(c, sample, mode, nets), c["tls_port"], urlsplit(c["base"]).hostname))
    if c["base"]:
        for u in c["users"].values():
            if p.active(u):
                feed["/" + u["token"]] = dict(expires=p.deadline(u), uid=u["az"], **profile_options(u))
                if not c["port"]:
                    continue
                # Independent of FakeDNS pool availability and all AZ URLs.
                item = dict(target="vpn", expires=p.deadline(u), uri=p.link(c, u))
                if "quota" in u:
                    item["usage"] = usage(u["quota"])
                feed[mobile_path(c, u, "vpn")] = item
        if feed:
            feed["titles"] = dict(p.titles(c), update_hours=c.get("update_hours", 6))
            if c.get("xhttp_port"):
                feed["xhttp_titles"] = dict(p.titles(c, xhttp=True), update_hours=c.get("update_hours", 6))
            if c.get("tls_port"):
                feed["tls_titles"] = dict(p.titles(c, tls=True), update_hours=c.get("update_hours", 6))
            # Store one route list regardless of the number of subscribers.
            feed["template"] = p.client(c, {"az": ""}, "az", nets)
            mobile_feed(p.advertised(c), feed["template"], feed)
            ng_xhttp_feed(p.advertised(c), feed)
            if not c["port"]:
                # Only publish XHTTP tokens. The shared templates are converted at request time.
                feed = {k: v for k, v in feed.items() if not k.startswith("/") or v.get("xhttp_port")}
            quotas = {u["az"]: u["quota"] for u in c["users"].values() if "quota" in u}
            for path, item in feed.items():
                if not path.startswith("/"):
                    continue
                q = quotas.get(item.get("uid"))
                if q:
                    item["usage"] = usage(q)
            app_groups(c, feed)
            restrict_feeds(c, feed)
            connection_pages(c, feed)
            protect_subscriptions(c, feed)
    return {SERVER: encode(server), FEED: encode(feed), STATE: encode(c),
            ETC / "resolv.conf": b"nameserver 127.0.0.1\n"}


def ready(timeout=5.0):
    """Wait for a live Stats API, including probe execution in the deadline."""
    deadline = time.monotonic() + timeout
    while (left := deadline - time.monotonic()) > 0:
        try:
            if live(CORE, timeout=min(1.0, left)):
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                result = counters(timeout=min(2.0, left))
                if time.monotonic() <= deadline:
                    return result
                break
        except (ValueError, subprocess.TimeoutExpired):
            pass
        if (left := deadline - time.monotonic()) > 0:
            time.sleep(min(.25, left))
    raise ValueError("Xray не ответил на локальный Stats API")


def api(command, *args, data=None, timeout=30):
    return net.run("ip", "netns", "exec", net.NS, XR, "api", command,
                   "--server=127.0.0.1:10085", *args, data=data, timeout=timeout)


def accounts(server, tag=p.INBOUND):
    inbound, = [i for i in server["inbounds"] if i["tag"] == tag]
    return {u["email"]: (u["id"], u.get("flow") or None) for u in inbound["settings"]["clients"]}


def running_accounts(tag=p.INBOUND):
    # Never log API output. It contains credentials for both profiles.
    rows = json.loads(api("inbounduser", "-tag=" + tag)).get("users") or []
    result = {u["email"]: (u["account"]["id"], u["account"].get("flow") or None) for u in rows}
    p.require(len(result) == len(rows), "Повтор учётной записи Xray")
    return result


def verify_accounts():
    server = json.loads(SERVER.read_bytes())
    for inbound in server["inbounds"]:
        tag = inbound["tag"]
        p.require(running_accounts(tag) == accounts(server, tag),
                  f"Список клиентов Xray на входе {tag} расходится с server.json")


def reconcile(server):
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


def counters(*, timeout=30):
    raw = api("statsquery", timeout=timeout)
    return {r["name"]: int(r.get("value", 0)) for r in json.loads(raw).get("stat") or []}


# Keep the original API for CLI consumers and the restore tools.
usage = access.usage
meter = access.meter
parse_limit = access.parse_limit
access_policy = access.access_policy


def quota_sample():
    def invocation():
        return system("show", "--property=InvocationID", "--value", CORE).strip()
    run = invocation()
    raw = counters()
    p.require(re.fullmatch("[0-9a-f]{32}", run) and int(run, 16) and invocation() == run,
              "Не удалось подтвердить запуск Xray для учёта лимитов")
    return run, raw


def collect_quotas(c):
    return access.collect_quotas(c, quota_sample)


def change_access(c, name, action, value, now):
    return access.change_access(c, name, action, value, now, quota_sample)


STATS = Path("/opt/antizapret-awg/awg_stats.py")


def traffic_snapshot(c, invocation, raw):
    # Xray keys its counters by email. Reissuing the same name can reuse
    # the counter, but must not transfer the previous owner's lifetime total.
    users = {}
    for name, user in c["users"].items():
        identity = hashlib.sha256(encode([user[m] for m in p.MODES])).hexdigest()
        users[name] = dict(identity=identity, active=p.active(user))
    traffic = {}
    for key, value in raw.items():
        match = re.fullmatch(r"user>>>(" + p.NAME + r"@(az|vpn))>>>traffic>>>(uplink|downlink)", key)
        if match:
            traffic.setdefault(match[1], {})[match[3]] = value
    return dict(invocation=invocation, users=users, traffic=traffic)


def record_traffic(c, retiring=False):
    # Called under the VLESS lock. Only quota snapshots allow a short
    # wait for AWG. Never reset Xray counters or pass credentials to the writer.
    def query(*args):
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL, timeout=3).strip()

    def invocation():
        return query("systemctl", "show", "--property=InvocationID", "--value", CORE)

    run = invocation()
    p.require(re.fullmatch("[0-9a-f]{32}", run) and int(run, 16), "Нет запуска Xray")
    raw = json.loads(query("ip", "netns", "exec", net.NS, XR, "api", "statsquery",
                           "--server=127.0.0.1:10085"))
    p.require(invocation() == run, "Xray перезапустился во время опроса")
    values = {r["name"]: int(r.get("value", 0)) for r in raw.get("stat") or []}
    snapshot = traffic_snapshot(c, run, values)
    if retiring:
        for user in snapshot["users"].values():
            user["active"] = False
    result = subprocess.run([sys.executable, "-I", STATS, "ingest-vless"], input=encode(snapshot),
                            capture_output=True, timeout=4)
    p.require(result.returncode == 0 and result.stdout.strip() == b"saved",
              "Не удалось сохранить статистику VLESS. Проверьте версию слоя AWG и доступ к базе")
    return run, values


def checkpoint_traffic(c, retiring=False):
    if c is None or not STATS.is_file():
        return
    try:
        return record_traffic(c, retiring)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        # Accounting must never prevent expiry, rollback or a service restart.
        print("Пропущен снимок статистики VLESS", file=sys.stderr)


def optional_units():
    return [name for name in (units.XSOCKET, units.XPROXY)
            if (UNIT / name).is_file() and not (UNIT / name).is_symlink()
            and (UNIT / name).read_bytes().startswith(units.OWNED.encode())]


def installed(*names):
    return [name for name in names if (UNIT / name).is_file()]


def guarded_feed():
    # The previous release may have been restored after a failed upgrade.
    # Its worker reads feed.json immediately and must not start at boot.
    worker = UNIT / "az-vless-feed@.service"
    return worker.is_file() and b"/feed.py --wait-ready\n" in worker.read_bytes()


def close_access(*, keep_waiting_feed=False):
    # Stop listeners first, including active proxy connections. Stopping only
    # the socket would leave existing connections and the old UUIDs alive.
    sockets = [] if keep_waiting_feed else [SUB]
    system("stop", *installed(ENTRY), *sockets, *installed(PROXY), *optional_units(), CORE)


def generation():
    invocation = system("show", "--property=InvocationID", "--value", CORE).strip()
    p.require(re.fullmatch("[0-9a-f]{32}", invocation) and int(invocation, 16), "Нет идентификатора запуска Xray")
    return config_generation(SERVER.read_bytes(), invocation, str(CURRENT.readlink()))


def config_generation(data, invocation, release):
    marker = dict(invocation=invocation, release=release, config=hashlib.sha256(data).hexdigest())
    if guarded_feed():
        marker["boot"] = delivery.boot_id()
    static = json.loads(data)
    # Preserve the old marker format when rolling back the first upgrade.
    if "HandlerService" in static.get("api", {}).get("services", []):
        for inbound in static["inbounds"]:
            inbound["settings"]["clients"] = []
        marker["static"] = hashlib.sha256(encode(static)).hexdigest()
    return marker


def serving(c):
    return (live(CORE) and live(units.DNS) and live(ENTRY) == bool(p.entry_ports(c)) and live(TIMER) and live(SUB) == bool(c["base"])
            and (not c.get("xhttp_port") or live(units.XSOCKET)))


def applied(c):
    marker = ETC / "active.json"
    return marker.exists() and serving(c) and marker.read_bytes() == encode(generation())


def hot_generation(c, files, recovering):
    marker = ETC / "active.json"
    if not marker.exists() or not SERVER.exists() or not serving(c):
        return None
    previous = json.loads(marker.read_bytes())
    disk = generation()
    target = config_generation(files[SERVER], disk["invocation"], disk["release"])
    # A killed hot writer may already have replaced server.json. Only the
    # membership digest can differ, never the running service or its routing.
    if not recovering and previous != disk:
        return None
    for key in ("invocation", "release", "static"):
        if key not in disk or previous.get(key) != disk[key] or disk[key] != target.get(key):
            return None
    return target


def speed_lock(lock, timeout=5.0):
    """Wait out a periodic sync without waiting indefinitely under Hub locks."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            left = deadline - time.monotonic()
            if left <= 0:
                raise
            time.sleep(min(left, 0.1))


def speed_refs():
    registry = delivery.registry_path(ETC.parent.parent)
    try:
        data = json.loads(registry.read_bytes())
        if data.get("version") == 1:
            return {ref for g in data["groups"].values() if (g.get("speed") or g.get("budget", {}).get("throttle")) and not g.get("deleting")
                    for ref in g["refs"]}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        pass
    return set()


def speed_outbounds(out):
    def current():
        return {o["tag"]: o for o in json.loads(api("lso"))["outbounds"]}

    installed = current()
    missing = [o for o in out if o["tag"] not in installed]
    if missing:
        api("ado", "stdin:", data=json.dumps(dict(outbounds=missing)))
        installed = current()
    for expected in out:
        actual = installed.get(expected["tag"], {})
        p.require(actual.get("senderSettings", {}).get("via") == expected["sendThrough"]
                  and actual.get("proxySettings", {}).get("_TypedMessage_") == "xray.proxy.freedom.Config",
                  "Не подтверждён исходящий адрес Xray")


def speed_routes(c, server, marker, requested=(), *, boot=False):
    """Only steer proven UUID pairs. Never match a public IP or a display name."""
    owner = json.loads(net.OWNER.read_bytes())
    users = {device_ref(u): name for name, u in c["users"].items()}
    p.require(set(requested) <= users.keys(), "Профиль VLESS изменился")
    known = owner.get("speed_slots", {})
    wanted = (set(requested) | known.keys()) & users.keys()
    if boot:
        available = max(0, 252 - len(known))
        wanted.update(sorted((speed_refs() & users.keys()) - known.keys())[:available])
    old = owner.get("speed_active", {})
    if not wanted and not old:
        return
    p.require("RoutingService" in server["api"]["services"], "Обновите модуль VLESS")
    net.speed_addresses(c, owner, wanted)
    active = {ref: users[ref] for ref in sorted(wanted)}
    invocation = marker["invocation"]
    if old == active and owner.get("speed_run") == invocation:
        return
    template = {o["tag"]: o for o in server["outbounds"]}
    rules = list(server["routing"]["rules"])
    tags = [i["tag"] for i in server["inbounds"]]
    routes, out = [], []
    for ref, name in active.items():
        slot = owner["speed_slots"][ref]
        for mode in p.MODES:
            tag = f"azhub-{slot}-{mode}"
            out.append(dict(template[mode], tag=tag, sendThrough=p.addr(c, mode, slot)))
            routes.append(p.rule(tag, inboundTag=tags, user=[f"regexp:^{name}@{mode}$"]))
    # Add new freedom handlers before changing routes. Retain the resolver and
    # fallback rules verbatim. Existing connections never have to be recycled.
    speed_outbounds(out)
    rules[1:1] = routes
    api("adrules", "stdin:", data=json.dumps(dict(routing=dict(rules=rules))))
    actual = [r["tag"] for r in json.loads(api("lsrules"))["rules"]]
    p.require(actual == [r["outboundTag"] for r in rules], "Не подтверждены маршруты скорости Xray")
    p.require(system("show", "--property=InvocationID", "--value", CORE).strip() == invocation,
              "Сменился запуск Xray")
    owner.update(speed_active=active, speed_run=invocation)
    net.save_owner(owner, "ready")


def publish_users(c, files, changed, target, pending):
    # Persist intent before editing the live ACL. A service starting mid-write
    # must load the target credentials. Publish subscription links last.
    write(pending, encode(c))
    if SERVER in changed:
        write(SERVER, files[SERVER])
    server = json.loads(files[SERVER])
    if "RoutingService" in server.get("api", {}).get("services", []):
        speed_routes(c, server, target)
    reconcile(server)
    p.require(generation() == target and serving(c), "Во время применения сменился запуск Xray")
    if STATE in changed:
        write(STATE, files[STATE])
    if FEED in changed:
        write(FEED, files[FEED])
    write(ETC / "active.json", encode(target))
    pending.unlink()
    durable(pending)


def path_check(c, domain="", port=443, checked=False):
    p.require(checked or net.healthy(c), "Нарушены адреса, маршрут или изоляция VLESS")
    try:
        for backend in p.backends(c).values():
            with socket.create_connection((p.addr(c, "transit"), backend), timeout=2,
                                          source_address=(p.addr(c, "transit", 1), 0)):
                pass
    except OSError as exc:
        raise ValueError("Хост не может подключиться к входу Xray") from exc
    if domain:
        p.hostname(domain)
        p.require(1 <= port <= 65535, "Неверный порт проверки")
    result = json.loads(net.run("ip", "netns", "exec", net.NS, "/usr/bin/python3", "-I",
                                CURRENT / "probe.py", p.addr(c, "az"), p.addr(c, "az", 1),
                                c["fake"], domain, str(port)))
    if "error" in result:
        raise ValueError(result["error"])
    p.require(result.get("dns") == "udp+tcp" and result.get("mapping") == ("tcp-ok" if domain else "not-probed"),
              "Неполный результат проверки VLESS")
    return result


def configure_boot(c):
    # Only the guarded loopback listener may start before reconciliation.
    # daemon-reload already loaded the units. Only configure next boot.
    disabled = [CORE, *installed(ENTRY)]
    if c["base"] and guarded_feed():
        system("enable", "--no-reload", SUB)
    else:
        disabled.append(SUB)
    system("disable", "--no-reload", *disabled)


def activate(c, rebuild=False):
    system("daemon-reload")
    configure_boot(c)
    if not live(TIMER):
        system("enable", "--now", TIMER)
    if rebuild or not net.healthy(c):
        system("stop", NETWORK)
        net.down()
        system("start", NETWORK)
    system("restart", CORE)
    # Type=simple reports active before the first gRPC request can succeed.
    # Extend only cold activation and rollback, never repeat the restart here.
    ready(timeout=20.0)
    # Rollback to an older release can legitimately restore a unit without DNS.
    if installed(units.DNS):
        p.require(live(units.DNS), "Не запустился DNS внутри сети VLESS")
    # After rollback this process still imports the rejected release. Verify
    # with the same installed code that actually built the namespace.
    net.run(CTL, "net-check")
    marker = generation()
    if "static" in marker:
        verify_accounts()
        server = json.loads(SERVER.read_bytes())
        if "RoutingService" in server.get("api", {}).get("services", []):
            # An optional limiter failure must not block startup for other users.
            try:
                speed_routes(c, server, marker, boot=True)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                print("Подготовка скорости VLESS отложена до сверки AZ Hub", file=sys.stderr)
    write(ETC / "active.json", encode(marker))
    if p.entry_ports(c):
        system("start", ENTRY)
    if c.get("xhttp_port"):
        system("start", units.XSOCKET)
    if c["base"]:
        system("start", SUB)
    p.require(applied(c), "Не подтверждён запуск VLESS")


def file_mode(path):
    return 0o644 if path.parent == UNIT or path.name == "resolv.conf" or path == subscription_port.SITE else 0o600


def reserve(c):
    # Shared only while choosing/reserving addresses. Never wait for systemd
    # while holding the AWG lock. AWG needs only these two public subnet names.
    with net.allocation_lock():
        nets = net.discover(c)
        write(ETC / "reserved.json", encode([c["az"], c["vpn"]]))
        return nets


def release_reservation():
    with net.allocation_lock():
        (ETC / "reserved.json").unlink(missing_ok=True)


def project_access(c, path=None):
    if path is None:
        path = delivery.registry_path(ETC.parent.parent)
    access.project_access(c, path)


def switch_release(release):
    point(CURRENT, release)
    # We hold the VLESS lock. A legacy timer worker may have imported the
    # previous release and be waiting for this lock. It cannot safely render
    # the new configuration. Leave the timer itself armed for crash recovery.
    if installed("az-vless-sync.service"):
        system("stop", "az-vless-sync.service")


def apply(c, release=None, fresh=False, recovering=False, periodic=False, *, resuming_install=False):
    old = None if fresh or recovering else read()
    project_access(c)
    sample = None
    if old and any("quota" in u for cfg in (c, old) for u in cfg["users"].values()):
        # Also checkpoint before a planned Xray restart. A missed sample must
        # not prevent revocation or recovery of other accounts.
        try:
            sample = quota_sample()
            access.collect_quotas(c, lambda: sample)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            print("Пропущен опрос лимитов VLESS. Повтор при следующей синхронизации.", file=sys.stderr)
    if any("quota" in u for u in c["users"].values()):
        # Keep confirmation tickets valid across counter-only writes.
        if (not periodic and c != old) or "policy_revision" not in c:
            c["policy_revision"] = secrets.token_hex(16)
    else:
        c.pop("policy_revision", None)
    p.validate(c)
    import page_style
    page_style.check_shared(c)
    if not periodic and any(u.get("device_binding") and
                            (not old or old["users"].get(name, {}).get("device_binding") != u["device_binding"])
                            for name, u in c["users"].items()):
        forward_hwid()
    pending = ETC / "pending.json"
    revoking = bool(old and withdrawn(old, c))
    if old and SERVER.exists() and any(not p.active(u) for u in c["users"].values()):
        # Expiry is time-based, so even the old state now evaluates inactive.
        server = json.loads(SERVER.read_bytes())
        live_emails = {email for i in server["inbounds"] for email in accounts(server, i["tag"])}
        revoking |= any(not p.active(u) and any(name+"@"+mode in live_emails for mode in p.MODES)
                        for name, u in c["users"].items())
    if revoking or recovering:
        # A failed DNS/NAT preflight must not silently keep withdrawn credentials
        # live. Persist the new ACL before doing any fallible network work.
        write(pending, encode(c))
    try:
        _apply(c, old, release, fresh, recovering, periodic, revoking, pending,
               resuming_install=resuming_install, sample=sample)
    except BaseException:
        if revoking or recovering:
            # Never report or leave a failed withdrawal as a successful grant.
            # The timer retries the persisted target with the listener closed.
            close_access()
        raise


def refresh_request_units(files, changed):
    service_files.refresh_request_units(ETC, files, changed, write=write, system=system)


def _switch_https(c, old, files, before, changed, pending):
    site = subscription_port.SITE
    # No inbound or ACL changes. Verify HTTPS before advertising it.
    write(pending, encode(c))
    try:
        if site in changed:
            write(site, files[site], 0o644)
            subscription_port.reload_site()
        subscription_port.verify_switch(c)
        write(FEED, files[FEED])
        write(STATE, files[STATE])
    except BaseException:
        write(pending, encode(old))
        write(FEED, before[FEED])
        write(STATE, before[STATE])
        if site in changed:
            write(site, before[site], 0o644)
            subscription_port.reload_site()
        pending.unlink()
        raise
    pending.unlink()
    durable(pending)


def _refresh_live(c, old, files, changed, target, pending, binary, *, periodic, enforce):
    """Apply membership and quota changes before updating request templates."""
    reservation = ETC / "reserved.json"
    if not reservation.exists() or reservation.read_bytes() != encode([c["az"], c["vpn"]]):
        reserve(c)
    path_check(c, checked=True)
    if periodic and SERVER in changed:
        check(binary, json.loads(files[SERVER]))
    if enforce or STATE in changed or SERVER in changed:
        if SERVER in changed:
            checkpoint_traffic(old)
        publish_users(c, files, changed, target, pending)
        if SERVER in changed:
            checkpoint_traffic(c)
    else:
        # Repair out-of-band membership drift without recycling the listener.
        reconcile(json.loads(files[SERVER]))
        if FEED in changed:
            write(FEED, files[FEED])


def _rollback_usage(old, samples, before, changed, nets):
    # Replay verified counters against the original cursors. The failed
    # request may have reset, raised or even removed an individual quota.
    if not any("quota" in u for u in old["users"].values()):
        return
    active = {name for name, u in old["users"].items() if p.active(u)}
    for sample in samples:
        if sample is not None:
            try:
                access.collect_quotas(old, lambda sample=sample: sample)
            except (ValueError, KeyError, TypeError):
                # Bad counters must not strand the failed configuration.
                print("Пропущен некорректный снимок лимитов при откате VLESS.", file=sys.stderr)
    if encode(old) == before[STATE]:
        return
    restored = {STATE: encode(old)}
    paths = [STATE]
    if "transit" in old:
        restored = build(old, nets, XR, verify=False)
        paths.append(FEED)
        if any(not p.active(old["users"][name]) for name in active):
            # A failed increase must not reopen an exhausted account.
            paths.append(SERVER)
    for path in paths:
        before[path] = restored[path]
        if path not in changed:
            changed.append(path)


def _apply(c, old, release, fresh, recovering, periodic, revoking, pending, *, resuming_install=False, sample=None):
    nets = net.discover(c, check_port=fresh or (not recovering and set(p.public_ports(c)) - set(p.public_ports(old))))
    binary = (release or CURRENT) / "xray"
    files = build(c, nets, binary, verify=not periodic)
    site = subscription_port.SITE
    # A custom nginx edit must not take unrelated REALITY clients offline during quota sync.
    # Also migrate the managed nginx header on upgrade. Doctor checks drift separately.
    switching = c.get("shared_443") != (old or {}).get("shared_443")
    if switching or c.get("tls_port") != (old or {}).get("tls_port") or ((release or recovering) and c.get("tls_port")):
        releasing = p.public_ports(old) if old else ()
        files[site] = subscription_port.transport(c, releasing)[1]
    check_dns_unit()
    service_files.plan_units(c, files, UNIT, optional_units(), ENTRY, PROXY)
    before = {path: path.read_bytes() if path.exists() else None for path in files}
    changed = [path for path in files if files[path] != before[path]]
    # DynamicUser already gave these proxies a read-only filesystem. Only
    # making that existing policy explicit can be applied without a restart.
    proxy_policy = {path for path in (UNIT / PROXY, UNIT / units.XPROXY)
                    if path in changed and not path.is_symlink() and files[path]
                    and before[path] == files[path].replace(b"ProtectSystem=strict\n", b"", 1)}
    # net-up is a oneshot. Its policy applies to the next start/stop, without
    # replacing the running namespace or dropping the current connections.
    network_unit = UNIT / NETWORK
    if (network_unit in changed and not network_unit.is_symlink() and files[network_unit]
            and before[network_unit] == files[network_unit].replace(units.NETWORK_POLICY.encode(), b"", 1)):
        proxy_policy.add(network_unit)
    previous = CURRENT.readlink() if CURRENT.is_symlink() else None
    if resuming_install:
        # A previous attempt can only have published these exact files.
        p.require(fresh and not any(net.present()) and
                  all(not path.is_symlink() and (before[path] is None or before[path] == files[path])
                      for path in files if path != site), "Проверьте файлы прерванной установки VLESS")
    elif fresh:
        p.require(not any(path.exists() or path.is_symlink() for path in files if path not in (STATE, site))
                  and not CTL.exists() and not CTL.is_symlink()
                  and not previous and not any(net.present()), "Уже есть файлы или сеть VLESS")
    else:
        p.require(previous and CTL.is_symlink() and CTL.readlink() == CURRENT / "manage.py",
                  "Повреждена установка VLESS")
    if fresh or release or recovering or switching or (UNIT / PROXY in changed and UNIT / PROXY not in proxy_policy):
        subscription_port.prepare_private()
        if c.get("shared_443"):
            import https_socket
            if https_socket.install(UNIT, write):
                system("daemon-reload")
    if switching and old and not recovering and c.get("shared_443") == "only":
        subscription_port.verify_switch(old)
    if (switching and old and not release and not recovering and not revoking
            and set(changed) <= {STATE, FEED, site} and applied(old)):
        return _switch_https(c, old, files, before, changed, pending)
    target = None
    # Only update definitions which leave the live network, sockets, DNS and Xray intact.
    templates = set() if recovering else {UNIT / "az-vless-feed@.service", UNIT / "az-vless-sync.service", *proxy_policy}
    if not fresh and not release and set(changed) <= {STATE, SERVER, FEED} | templates:
        target = hot_generation(c, files, recovering)
    if target:
        net.recover_speed(c)
    if target and net.healthy(c):
        _refresh_live(c, old, files, changed, target, pending, binary,
                      periodic=periodic, enforce=recovering or revoking)
        refresh_request_units(files, [path for path in changed if path in templates])
        return

    if periodic:
        build(c, nets, binary)
    reserve(c)
    # Record intent before publishing any file. A killed writer leaves the
    # desired state available to sync. A revocation is never rolled back.
    write(pending, encode(c))
    samples = [sample]
    activated = False
    try:
        if not fresh:
            samples.append(checkpoint_traffic(old))
            # During first sync keep requests already queued by systemd. The
            # worker cannot read any credentials until pending.json is gone.
            waiting = (periodic and bool(c["base"]) and guarded_feed()
                       and not delivery.boot_checked(ETC, delivery.boot_id()) and not live(CORE))
            close_access(keep_waiting_feed=waiting)
            if release:
                system("stop", NETWORK)
        if release:
            if fresh:
                point(CURRENT, release)
            else:
                switch_release(release)
        if fresh:
            point(CTL, CURRENT / "manage.py")
        service_files.publish(changed, files, mode=file_mode, write=write)
        if site in changed or ((recovering or resuming_install) and site in files):
            subscription_port.reload_site()
        activate(c, rebuild=bool(release))
        activated = True
        if (site in changed or resuming_install) and c.get("tls_port"):
            if switching or c.get("shared_443"):
                subscription_port.verify_switch(c)
            else:
                subscription_port.check_tls(c)
        pending.unlink()
        durable(pending)
        checkpoint_traffic(c)
    except BaseException:
        if activated and old and not revoking:
            samples.append(checkpoint_traffic(c))
        with contextlib.suppress(Exception):
            close_access()
        if recovering or revoking or resuming_install:
            raise
        if fresh:
            with contextlib.suppress(Exception):
                system("disable", "--now", TIMER, *installed(ENTRY), SUB, CORE)
        if release:
            with contextlib.suppress(Exception):
                system("stop", NETWORK)
                net.down()
        if old:
            _rollback_usage(old, samples, before, changed, nets)
            write(pending, encode(old))
        service_files.publish(changed, before, mode=file_mode, write=write, rollback=True)
        if release:
            point(CURRENT, previous)
        if site in changed:
            try:
                subscription_port.reload_site()
            except (ValueError, OSError, subprocess.SubprocessError):
                print("Файл nginx восстановлен. Проверьте nginx -t и перечитайте настройки.", file=sys.stderr)
        if fresh:
            CTL.unlink(missing_ok=True)
            (ETC / "active.json").unlink(missing_ok=True)
            release_reservation()
            system("daemon-reload")
        else:
            # Pre-transit releases cannot safely reopen with the old topology.
            if "transit" in old:
                activate(old, rebuild=bool(release))
            else:
                system("daemon-reload")
                system("disable", "--now", CORE, ENTRY, SUB, TIMER)
        pending.unlink(missing_ok=True)
        durable(pending)
        raise


def remove(c):
    import https_socket
    import page_style
    check_dns_unit()
    p.require(not c.get("shared_443"), "Сначала отключите общий HTTPS 443")
    page_style.check_shared({})
    p.require(CTL.is_symlink() and CTL.readlink() == CURRENT / "manage.py", "Чужой az-vless")
    # Read the installed helper while the current release link still exists.
    nginx_files = https_socket.artifacts(UNIT)
    if c.get("tls_port"):
        original, updated = subscription_port.transport(dict(c, tls_port=0))
        write(subscription_port.SITE, updated, 0o644)
        try:
            subscription_port.reload_site()
        except BaseException:
            write(subscription_port.SITE, original, 0o644)
            subscription_port.reload_site()
            raise
    checkpoint_traffic(c, retiring=True)
    system("disable", "--now", TIMER, *installed(ENTRY), SUB, CORE)
    system("stop", *installed(PROXY), *optional_units(), NETWORK)
    net.down()
    # Retained state must never resurrect an interrupted withdrawal on reinstall.
    pending = ETC / "pending.json"
    if pending.exists():
        desired = json.loads(pending.read_bytes())
        p.validate(desired)
        write(STATE, encode(desired))
    for name in set(units.units(dict(c, xhttp_port=0))) | set(optional_units()):
        (UNIT / name).unlink(missing_ok=True)
    CTL.unlink()
    point(CURRENT, None)
    release_reservation()
    for path in (SERVER, FEED, ETC / "resolv.conf", ETC / "active.json", ETC / "pending.json", ETC / ".initial.json"):
        path.unlink(missing_ok=True)
    for path, data, _ in reversed(nginx_files):
        if os.path.lexists(path) and https_socket.matches(path, data):
            path.unlink()
            durable(path)
    system("daemon-reload")
    print("VLESS отключён. Сохранены закрытое состояние и версии модуля. Для возврата используйте install --restore.")


def export(c, name):
    u = c["users"][name]
    p.require(p.active(u), "Проверьте паузу в карточке, срок и лимит трафика")
    nets = net.discover(c)
    return dict(az=p.client(c, u, "az", nets), vpn=ng_vpn(c, u),
                link=p.link(c, u, name) if c["port"] else "",
                subscription=c["base"] + "/" + u["token"] if c["base"] and c["port"] and "az" in p.enabled_modes(u)
                and p.effective_page_policy(u)[0] == list(p.PAGE_APPS) else "")


def admin_file(c, name, app, kind, mode):
    """Render one file locally for the administrator without publishing any URL."""
    user = c["users"][name]
    p.require(p.eligible(user), "Проверьте срок и доступ клиента")
    amnezia_key = app == "amnezia"
    if amnezia_key:
        apps, files = p.effective_page_policy(user)
        p.require(files and "happ" in apps and mode in p.enabled_modes(user),
                  "Для AmneziaVPN требуется разрешение на скачивание JSON Happ в выбранном режиме")
        app = "happ"
    ports = p.inputs(p.advertised(c))
    p.require(kind in ports and (app != "singbox" or kind == "tcp")
              and (mode == "az" or app in ("happ", "v2rayng")), "Этот вариант недоступен")
    classic = p.client(c, {"az": ""}, "az", net.discover(c))
    flags = options.flags(c)
    if mode == "vpn":
        data = {"ng_vpn": ng_vpn(c, {"vpn": ""}),
                "happ_vpn": android_profile.happ_vpn(p.client(c, {"vpn": ""}, "vpn", []), flags["vpn"])}
    else:
        target = "v2rayng" if app == "singbox" else app
        data = {"template": classic, "mobile": {target: android_profile.android(classic, target, flags["az"])}}
    key = "v2rayng" if app == "v2rayng-tun" else "vpn" if mode == "vpn" and app != "happ" else app
    pair = user.get("transport", {}).get(key)
    if app == "singbox":
        item = dict(target=app, uid=user["az"], **profile_options(user))
        if pair:
            item["transport"] = pair
        return delivery.render(data, item)
    spec = dict(uid=user[mode], kind=kind, mode=mode, port=ports[kind],
                transport=pair, happ_fp=user.get("happ_fingerprint", "firefox"),
                host=urlsplit(c["base"]).hostname if kind == "tls" else "")
    profile = delivery.app_profile(data, dict(target=app, **profile_options(user)), spec)
    if amnezia_key:
        from amnezia import export_uri
        return export_uri(profile, f"{name} · {profile['remarks']}")
    return profile


def sync():
    try:
        pending = ETC / "pending.json"
        c = json.loads(pending.read_bytes()) if pending.exists() else read()
        p.validate(c)
        # Retain credentials for renewal. The generated ACL and feeds exclude
        # suspended users.
        if c.get("sid_due") and c["sid_due"] <= time.time():
            options.rotate(c, int(time.time()))
        apply(c, recovering=pending.exists(), periodic=True)
    except Exception:
        close_access()
        raise
    # Expiry and pending withdrawals have already been enforced. A failed
    # key generation must leave the working pair available until the retry.
    if c.get("key_due") and c["key_due"] <= time.time():
        rotate_keys(c, int(time.time()))
        apply(c)


def ticket(c, action, name, admin, value=None):
    p.require(name in c["users"], "Клиент не найден")
    if action in ("renew", "quota", "reset-quota", "transport", "page-policy"):
        p.require(action == "reset-quota" or value, "Укажите значение")
        change_access({"users": {name: dict(c["users"][name])}}, name, action, value, int(time.time()))
    return dict(action=action, name=name, admin=admin, value=value, revision=revision(c))


def confirmation(c, a):
    directory = CONFIRM
    directory.mkdir(mode=0o700, exist_ok=True)
    now = time.time()
    for path in directory.glob("*.json"):
        if now - path.stat().st_mtime > 120:
            path.unlink(missing_ok=True)
    if a.cmd == "prepare":
        nonce = secrets.token_hex(16)
        write(directory / (nonce + ".json"), encode(dict(
            ticket(c, a.action, a.name, a.admin, getattr(a, "value", None)), until=now+120)))
        print(json.dumps(nonce))
        return
    p.require(re.fullmatch("[0-9a-f]{32}", a.nonce), "Неверное подтверждение")
    path = directory / (a.nonce + ".json")
    saved = json.loads(path.read_bytes())
    path.unlink()
    p.require(saved.pop("until") >= now and saved == ticket(c, saved["action"], saved["name"], a.admin, saved.get("value")),
              "Подтверждение устарело")
    a.cmd, a.name = saved["action"], saved["name"]
    a.value = saved["value"]


def revision(c):
    if "policy_revision" in c:
        users = {n: access_policy(u) for n, u in c["users"].items()}
        return hashlib.sha256(encode(dict(c, users=users))).hexdigest()
    stat = STATE.stat() if STATE.exists() else None
    return [stat.st_ino if stat else None, stat.st_ctime_ns if stat else None, hashlib.sha256(encode(c)).hexdigest()]


def settings(c, a):
    # Telegram stores only the proposed arguments, bound to this administrator
    # and state revision. Recheck network availability at confirmation time.
    confirmed = False
    if a.confirm:
        p.require(not a.plan and not a.prepare, "Подтверждение нельзя совместить с планом")
        p.require(a.admin and re.fullmatch("[0-9a-f]{32}", a.confirm), "Неверное подтверждение")
        path = CONFIRM / ("settings-" + a.confirm + ".json")
        saved = json.loads(path.read_bytes())
        path.unlink()
        p.require(saved["until"] >= time.time() and saved["admin"] == a.admin
                  and saved["revision"] == revision(c), "Подтверждение устарело")
        a = argparse.Namespace(**saved["args"])
        confirmed = True
    target, https, report, changed = management_plan.settings(c, a, XR, build)
    if not changed:
        print(json.dumps(report))
        return
    if a.rotate_keys:
        report["public_key"] = "будет создан при применении"
    if a.rotate_sid and (a.plan or (a.prepare and not confirmed) or (not a.yes and not confirmed)):
        report["sid_label"] = "новый при применении"
    if a.certificate == "status" or a.plan:
        pass
    elif a.prepare and not confirmed:
        CONFIRM.mkdir(mode=0o700, exist_ok=True)
        for path in CONFIRM.glob("settings-*.json"):
            if time.time() - path.stat().st_mtime > 120:
                path.unlink(missing_ok=True)
        nonce = secrets.token_hex(16)
        write(CONFIRM / ("settings-" + nonce + ".json"), encode(dict(
            admin=a.prepare, revision=revision(c), args=vars(a), until=time.time()+120)))
        report["nonce"] = nonce
    else:
        if report["confirm"] and not (a.yes or confirmed):
            print(json.dumps(report, ensure_ascii=False, indent=2), file=sys.stderr)
            raise ValueError("Проверьте план и повторите с --yes")
        if a.rotate_keys:
            rotate_keys(target, int(time.time()))
            report.update(options.summary(target))
        if https is None:
            apply(target)
        else:
            # The page embeds absolute subscription URLs, including the HTTPS port.
            p.require(target == dict(c, base=target["base"]) and applied(c), "Сначала проверьте az-vless doctor")
            def commit_port():
                previous = FEED.read_bytes()
                data = json.loads(previous)
                connection_pages(target, data)
                write(FEED, encode(data))
                try:
                    write(STATE, encode(target))
                except BaseException:
                    write(FEED, previous)
                    raise
            subscription_port.publish(c, https, write, commit_port)
        report["result"] = "Настройки сохранены."
    print(json.dumps(report, ensure_ascii=False, indent=2))


def resume_install(a, marker, pending):
    """Continue only an unstarted, client-free first installation of this checkout."""
    message = "Проверьте прерванную установку VLESS и повторите исходную команду"
    p.require(not a.restore and not ETC.is_symlink() and not ETC.stat().st_mode & 0o077
              and not marker.is_symlink() and marker.is_file()
              and not pending.is_symlink() and pending.is_file() and not os.path.lexists(ETC / "active.json"), message)
    record = json.loads(marker.read_bytes())
    raw = pending.read_bytes()
    p.require(record["args"] == install_request(a) and record["sha"] == hashlib.sha256(raw).hexdigest(), message)
    c = json.loads(raw)
    p.validate(c)
    release = Path(record["release"])
    p.require(not c["users"] and release.parent == CURRENT.parent and release.name.startswith("release-")
              and not release.is_symlink() and release.is_dir()
              and (not os.path.lexists(CURRENT) or CURRENT.is_symlink() and CURRENT.readlink() == release)
              and (not os.path.lexists(CTL) or CTL.is_symlink() and CTL.readlink() == CURRENT / "manage.py"), message)
    binary = release / "xray"
    p.require(not binary.is_symlink() and hashlib.sha256(binary.read_bytes()).hexdigest() == record["binary"]
              and all(not (release / f).is_symlink() and (release / f).read_bytes() == (SRC / f).read_bytes()
                      for f in FILES), message)
    validator = release / "client-check"
    stamp = release / "disconnect.sha256"
    if record["binary"] == disconnect.BINARY:
        p.require(not validator.is_symlink() and not stamp.is_symlink()
                  and hashlib.sha256(validator.read_bytes()).hexdigest() == disconnect.CLIENT
                  and stamp.read_bytes() == (disconnect.BINARY + "\n").encode(), message)
    else:
        p.require(not os.path.lexists(validator) and not os.path.lexists(stamp), message)
    if a.plan:
        report = {"resume": True}
        net.discover(c, check_port=True, report=report)
        management_plan.describe(c, a, report)
        print(json.dumps(report))
        return
    check_install_role()
    apply(c, release, fresh=True, resuming_install=True)
    marker.unlink(missing_ok=True)


def install_request(a):
    return hashlib.sha256(encode({k: v for k, v in vars(a).items() if k != "plan"})).hexdigest()


def install(a: argparse.Namespace) -> None:
    marker = ETC / ".initial.json"
    pending = ETC / "pending.json"
    if os.path.lexists(pending) and not a.restore:
        return resume_install(a, marker, pending)
    p.require(not CURRENT.exists() and (not STATE.exists() or a.restore), "Уже есть состояние VLESS")
    request = None if a.restore else install_request(a)
    c = management_plan.installation(a)
    report = {}
    extra = {"extra_ports": [c["tls_port"]]} if c.get("tls_port") else {}
    net.discover(c, fresh=not a.restore, check_port=set(p.public_ports(c)), report=report if a.plan else None, **extra)
    if a.restore:
        # Disaster recovery must still work during DNS or upstream outages.
        previous = None
        if STATE.exists():
            with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                previous = read()
        report["restore"] = review_restore(previous, c, a)
    elif c["port"] or c.get("xhttp_port"):
        report["target_check"] = options.check_sni(c["sni"])
    if a.plan:
        management_plan.describe(c, a, report)
        print(json.dumps(report))
        return
    if a.download:
        p.require(not a.xray and not a.sha256, "Выберите загрузку или локальный Xray")
        import setup_vless
        with tempfile.TemporaryDirectory() as tmp:
            release = stage(setup_vless.download(Path(tmp)), setup_vless.BINARY)
    else:
        p.require(a.xray and a.sha256, "Укажите --download или --xray и --sha256")
        release = stage(a.xray, a.sha256)
    if not a.restore:
        c.update(initial(a, release / "xray"))
    ETC.mkdir(mode=0o700, exist_ok=True)
    p.require(not ETC.is_symlink() and ETC.stat().st_mode & 0o077 == 0, "Нужен закрытый каталог состояния")
    check_install_role()
    if request:
        durable(ETC)
        write(marker, encode(dict(args=request, sha=hashlib.sha256(encode(c)).hexdigest(), release=str(release),
                                  binary=hashlib.sha256((release / "xray").read_bytes()).hexdigest())))
    apply(c, release, fresh=True)
    if request:
        marker.unlink(missing_ok=True)


def main(a):
    cmd = a.cmd
    expected = getattr(a, "device_key", None)
    if expected is not None:
        p.require((cmd == "add" and expected == "new") or
                  (cmd in ("delete", "device-binding") and re.fullmatch("[a-f0-9]{64}",expected)),
                  "Проверьте операцию и отпечаток ключа устройства")
    if cmd == "install":
        return install(a)
    if cmd == "sync":
        # A rollback can run an older installer without switch_release().
        # Re-enter through the installed command after waiting on its lock.
        if Path(sys.argv[0]) == CTL and CURRENT.resolve(strict=True) != SRC:
            os.execv(CTL, [str(CTL), "sync"])
        sync()
        return
    pending = ETC / "pending.json"
    recovering = pending.exists()
    if recovering:
        p.require(cmd in ("remove", "update"), "Применение не завершено. Выполните az-vless sync")
        c = json.loads(pending.read_bytes())
        p.validate(c)
    else:
        c = read()
    if cmd == "speed-prepare":
        net.recover_speed(c)
        p.require(applied(c) and net.healthy(c), "Сначала дождитесь готовности VLESS")
        speed_routes(c, json.loads(SERVER.read_bytes()), generation(), a.refs)
        return
    if cmd in ("prepare", "confirm"):
        confirmation(c, a)
        if cmd == "prepare":
            return
        cmd = a.cmd
    if cmd == "update":
        release = stage(a.xray, a.sha256)
        if service_files.order_legacy_recovery(UNIT, SRC):
            system("daemon-reload")
        apply(c, release, recovering=recovering)
    elif cmd == "settings":
        settings(c, a)
    elif cmd == "remove":
        remove(c)
    elif cmd == "backup":
        with a.file.open("xb") as f:
            f.write(encode(binding_snapshot(c)))
    elif cmd == "restore":
        restored = prepare_snapshot(c, a)
        review_restore(c, restored, a)
        nets = net.discover(restored, check_port=set(p.public_ports(restored)) - set(p.public_ports(c)))
        build(restored, nets, XR)
        if a.plan:
            return
        apply(restored)
    elif cmd == "doctor":
        report = {}
        nets = net.discover(c, report=report)
        p.require(applied(c), "Не подтверждено поколение Xray")
        ready()
        verify_accounts()
        checks = path_check(c, a.domain, a.probe_port)
        upstream.check_routes(net.run, c, net.DEV, report["warp"], a.require_warp_route)
        for path, data in build(c, nets, XR).items():
            p.require(path.read_bytes() == data, "Устарел " + path.name)
        if c.get("tls_port"):
            original, expected = subscription_port.transport(c)
            p.require(original == expected, "Проверьте конфигурацию XHTTP TLS в nginx")
            subscription_port.verify_switch(c)
        print(json.dumps(dict(checks, **report,
                              selective_disconnect=hashlib.sha256(XR.read_bytes()).hexdigest() == disconnect.BINARY,
                              primary=p.primary(c), tls_port=c.get("tls_port", 0), xhttp_port=c.get("xhttp_port", 0),
                              advertised_tls_port=p.advertised(c).get("tls_port", 0),
                              **{k: c[k] for k in ("host", "sni", "port", "az", "vpn", "transit", "fake")})))
    elif cmd in ("online", "observe"):
        def identity(name):
            return hashlib.sha256(encode([c["users"][name][m] for m in p.MODES])).hexdigest()

        def query(email):
            return online.query(net.NS, XR, email)

        p.require(json.loads(SERVER.read_bytes())["policy"]["levels"]["0"].get("statsUserOnline"),
                  "Передача адресов ещё не включена")
        if cmd == "observe":
            wanted = json.load(sys.stdin)
            users = {name: uid for name, uid in wanted.items()
                     if name in c["users"] and identity(name) == uid}
            print(json.dumps(online.observe(query, users)))
        else:
            p.require(a.name in c["users"], "Неизвестный клиент")
            print(json.dumps(online.client(query, a.name, identity(a.name) if a.last else None)))
    elif cmd == "page-policy" and a.value is None:
        apps, files = p.page_policy(c["users"][a.name])
        print(json.dumps(dict(apps=apps, json=files)))
    elif cmd == "list":
        print(json.dumps({n: dict(p.status(u), transport=p.transports(u), custom=list(u.get("transport", {})),
                                  pages=bool(c["base"]), page_policy=p.page_policy(u), hwid=bool(u.get("device_binding")),
                                  file_transports=list(p.inputs(c)), enabled_modes=p.enabled_modes(u), native_apps=True,
                                  primary=p.primary(c), tcp=bool(c["port"]))
                          if a.all else u["expires"] for n, u in c["users"].items()
                          if a.all or p.active(u)}))
    elif cmd == "stats":
        if a.record:
            record_traffic(c)
        else:
            print(json.dumps(counters()))
    elif cmd == "subscriptions":
        if a.app:
            p.require(a.xhttp is None and not a.xhttp_tls, "Приложение получает все доступные транспорты")
            user = c["users"][a.name]
            p.require(p.active(user), "Проверьте паузу в карточке, срок и лимит трафика")
            print(json.dumps(app_link(c, user, json.loads(FEED.read_bytes()), a.app, a.access or "az")))
            return
        p.require(not a.access, "Для --access укажите --app")
        if a.page:
            p.require(a.xhttp is None and not a.xhttp_tls, "Страница уже включает все доступные транспорты")
            print(json.dumps(page_link(c, a.name, a.page)))
            return
        print(json.dumps(subscriptions(c, a.name, a.happ, vpn_only=a.vpn_only, xhttp=a.xhttp,
                                       tls=a.xhttp_tls, v2rayng=a.v2rayng)))
    elif cmd == "export":
        tls = a.xhttp_tls or (a.xhttp is None and p.primary(c) == "tls")
        a.xhttp = tls or (p.primary(c) == "xhttp" if a.xhttp is None else a.xhttp)
        port = p.advertised(c).get("tls_port" if tls else "xhttp_port")
        host = urlsplit(c["base"]).hostname if tls else None
        p.require(a.xhttp or c["port"], "TCP Reality выключен")
        if a.file_app:
            print(json.dumps(admin_file(c, a.name, a.file_app, "tls" if tls else "xhttp" if a.xhttp else "tcp", a.mode or "az")))
            return
        p.require(not a.mode, "Для --mode укажите --file-app")
        data = export(c, a.name)
        if a.xhttp:
            p.require(port, "XHTTP выключен")
            data = {mode: data[mode] for mode in p.MODES}
        if a.android:
            data = android_profile.android(data["az"], a.android, options.flags(c)["az"])
            key = "happ" if a.android == "happ" else "v2rayng"
            delivery.transport(data, c["users"][a.name].get("transport", {}).get(key))
            if a.xhttp:
                delivery.as_xhttp(data, port, c["users"][a.name].get("transport", {}).get(key), host)
            check(XR, data)
        elif a.xhttp:
            for mode, profile in data.items():
                key = "vpn" if mode == "vpn" else "v2rayng"
                pair = c["users"][a.name].get("transport", {}).get(key)
                delivery.as_xhttp(delivery.transport(profile, pair), port, pair, host)
                check(XR, profile)
        print(json.dumps(data))
    else:
        previous = None
        if cmd in ("delete", "device-binding"):
            user = c["users"][a.name]
            ref = device_ref(user)
            p.require(not expected or expected == ref, "Ключ устройства изменился")
            previous = user.get("device_binding")
        if cmd == "device-binding":
            p.require(expected and re.fullmatch("azd[a-f0-9]{12}", a.name), "Используйте карточку устройства")
            if a.value == "off":
                user.pop("device_binding", None)
            else:
                p.require(a.value != "bind" or not previous, "Для смены используйте сброс")
                user["device_binding"] = dict(nonce=secrets.token_hex(32))
        elif cmd == "add":
            p.require(all(a.name.lower() != n.lower() for n in c["users"]), "Имя уже занято")
            c["users"][a.name] = dict(p.new_user(a.days), **options.defaults(c))
            if a.quota:
                change_access(c, a.name, "quota", a.quota, int(time.time()))
        elif cmd in ("renew", "quota", "reset-quota", "transport", "page-policy"):
            change_access(c, a.name, cmd, getattr(a, "value", None), int(time.time()))
        elif cmd == "delete":
            del c["users"][a.name]
        elif cmd == "rotate":
            c["users"][a.name].pop("legacy_links", None)
            c["users"][a.name]["token"] = secrets.token_hex(32)
        else:
            raise ValueError("Неизвестная команда")
        apply(c)
        if cmd == "add" and expected == "new":
            user = c["users"][a.name]
            print("AZ_DEVICE_REF=" + device_ref(user))
        if previous:
            (delivery.BINDINGS / previous["nonce"]).unlink(missing_ok=True)


if __name__ == "__main__":
    os.umask(0o077)
    args = parser().parse_args()
    try:
        p.require(os.geteuid() == 0, "Нужен root")
        # systemd invokes network lifecycle while the administrator holds the lock.
        if args.cmd == "geo-update":
            print("Геолокацией управляет AZ-Hub. Для обновления локальных баз используйте "
                  "«Информация → Геолокация → Обновить базы» или "
                  "python3 -IB /opt/antizapret-awg/az_geo.py update")
        elif args.cmd in ("online", "observe"):
            # External lookups must not hold the configuration lock.
            main(args)
        elif args.cmd == "net-up":
            with net.allocation_lock():
                net.up(read())
        elif args.cmd == "net-down":
            net.down()
        elif args.cmd == "net-check":
            path_check(read())
        elif args.cmd == "install" and args.plan:
            main(args)
        else:
            with open("/run/az-vless.lock", "a") as lock:
                if args.cmd == "speed-prepare":
                    try:
                        speed_lock(lock)
                    except BlockingIOError:
                        print("Выполняется другая операция VLESS", file=sys.stderr)
                        sys.exit(os.EX_TEMPFAIL)
                else:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                main(args)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc) if isinstance(exc, ValueError) else "Ошибка VLESS: " + type(exc).__name__)
