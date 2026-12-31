"""Identify the owner of OpenVPN tunnel addresses before OpenVPN installs a route."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import az_queues as queues
import az_speed as speed

TUNNELS = ("antizapret-tcp", "antizapret-udp", "vpn-tcp", "vpn-udp")
SYSTEM = Path("/etc/systemd/system")
SERVER = Path("/etc/openvpn/server")
HOOK = Path("/usr/local/lib/az-hub-ovpn-speed")
UNIT = "az-hub-ovpn-speed"
RUNTIME = Path("/run") / UNIT
SOCKET = RUNTIME / "events.sock"
BASE = Path("/opt/antizapret-awg")
DISABLED = Path("/var/lib/az-hub/ovpn-speed.disabled")
OPT_OUT = "AZ Hub OpenVPN speed disabled by administrator\n"
SETUP_LOCK = Path("/run/az-hub-ovpn-speed.lock")
BINARIES = ("openvpn", "/usr/local/sbin/openvpn", "/usr/sbin/openvpn")
# The calls/DCO launcher passes the instance's arguments to execv unchanged.
# Match only these complete templates. Never interpolate arbitrary unit arguments.
STATUS_ARGS = "--status /run/openvpn-server/status-%i.log --status-version 2 --suppress-timestamps"
DCO_COMMAND = "/usr/bin/python3 -IB /opt/az-ovpn-dco/runtime.py start %i " + STATUS_ARGS
RELAY_BINARY = "/opt/az-relays-ovpn/openvpn"
PROGRAMS = (*BINARIES, DCO_COMMAND)

# Run as the OpenVPN user. Never pass keys or the full environment to the worker.
CLIENT = r"""#!/usr/bin/python3 -IB
import os, socket, sys, json, ipaddress, hashlib
from pathlib import Path
action, raw, *names = sys.argv[1:]
try:
    addr = str(ipaddress.IPv4Address(raw))
except ValueError:
    sys.exit(0)
dev = os.environ.get("dev", "")
if dev not in ("antizapret-udp","antizapret-tcp","vpn-udp","vpn-tcp"):
    sys.exit(0)
root = Path("/run/az-hub-ovpn-speed")
msg = [dev, action, addr, names[0] if names else "", os.environ.get("tls_serial_hex_0", ""),
       os.environ.get("ifconfig_pool_remote_ip", "")]
try:
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(4)
        s.connect(str(root / "events.sock"))
        s.sendall(json.dumps(msg).encode() + b"\n")
        reply = s.recv(1)
        if reply in (b"0", b"1"):
            sys.exit(int(reply == b"0" and action != "delete"))
except OSError:
    pass
# No outage for unrelated addresses if the helper is unavailable.
if action == "delete":
    sys.exit(0)
if (root / (dev + "-" + addr)).exists():
    sys.exit(1)
if msg[3] and msg[4] and msg[5] == addr:
    number = int(msg[4].replace(":", ""), 16)
    ident = hashlib.sha256(f"{msg[3]}/{number}".encode()).hexdigest()
    sys.exit(int((root / ("limited-" + ident)).exists()))
"""
OLD_LISTENER = f"""[Unit]
Description=AZ Hub OpenVPN address events
[Socket]
ListenStream={SOCKET}
SocketUser=nobody
SocketMode=0600
DirectoryMode=0711
Accept=yes
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
"""
# OpenVPN drops privileges to nobody. Give only that UID permission to
# connect, never ownership of the socket or access for all of nogroup.
LISTENER = OLD_LISTENER.replace("SocketUser=nobody", f"""SocketUser=root
StandardInput=data
StandardInputText=a {SOCKET} - - - - u:nobody:-w-
ExecStartPost=/usr/bin/systemd-tmpfiles --create -
ExecStartPost=/usr/bin/setpriv --reuid=nobody --regid=nogroup --clear-groups /usr/bin/test -w {SOCKET}""")
_WORKER_BASE = f"""[Unit]
Description=AZ Hub OpenVPN speed event
[Service]
ExecStart=/usr/bin/python3 -IB {BASE}/az_ovpn_speed.py
StandardInput=socket
StandardOutput=socket
StandardError=journal
UMask=0077
NoNewPrivileges=yes
ProtectHome=read-only
ProtectSystem=strict
"""
OLD_WORKER = _WORKER_BASE + """ReadWritePaths=/run
CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
RuntimeMaxSec=8
"""
# Queue ownership is shared with the reconciler and must survive an event process.
WORKER = _WORKER_BASE + """RuntimeDirectory=az-hub/speed
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ReadWritePaths=/run/az-hub-ovpn-speed
InaccessiblePaths=-/root/.ssh -/root/.gnupg -/root/.aws
ProtectControlGroups=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
LockPersonality=yes
LimitCORE=0
CapabilityBoundingSet=CAP_NET_ADMIN
RuntimeMaxSec=8
"""


def dropin(dev):
    return SYSTEM / f"openvpn-server@{dev}.service.d" / "zz-az-hub-speed.conf"


def override(program):
    return f"""# Managed by AZ Hub. Applies at the next start of this instance.
[Service]
ExecStart=
ExecStart={program} --config %i.conf --learn-address {HOOK}
"""


def network(dev):
    if dev not in TUNNELS:
        raise ValueError("Неизвестный интерфейс OpenVPN")
    conf = SERVER / (dev + ".conf")
    if conf.is_symlink() or conf.parent.resolve() != SERVER:
        raise ValueError("Нестандартный путь OpenVPN")
    options = {}
    for line in conf.read_text().splitlines():
        fields = line.split("#")[0].split()
        if fields:
            options.setdefault(fields[0].removeprefix("--"), []).append(fields[1:])
    required = dict(dev=dev, cd=str(SERVER), user="nobody", topology="subnet")
    required["script-security"] = "2"
    if (options.keys() & {"learn-address", "config", "chroot", "username-as-common-name",
                          "verify-client-cert", "client-cert-not-required", "server-ipv6"}
            or any(options.get(k) != [[v]] for k, v in required.items())
            or options.get("management") != [[f"/run/openvpn-server/{dev}.sock", "unix"]]):
        raise ValueError("Нестандартный OpenVPN " + dev)
    (server,) = options.get("server", [])
    address, mask = server
    return ipaddress.IPv4Network((address, mask))


def program(dev):
    network(dev)
    line = subprocess.check_output(["systemctl", "show", "openvpn-server@" + dev,
                                    "-p", "ExecStart", "--value"], timeout=3, text=True)
    for exe in PROGRAMS:
        for extra in ("", " --learn-address " + str(HOOK)):
            if line.count("argv[]=") == 1 and f"argv[]={exe.replace('%i', dev)} --config {dev}.conf{extra} ;" in line:
                return exe
    raise ValueError("Неизвестная команда запуска OpenVPN " + dev)


def process(dev):
    pid = int(speed.run("systemctl", "show", "openvpn-server@" + dev, "-p", "MainPID", "--value"))
    if not pid:
        return 0, False
    args = (Path("/proc")/str(pid)/"cmdline").read_bytes().decode().strip("\0").split("\0")
    base = ["--config", dev+".conf"]
    status = STATUS_ARGS.replace("%i", dev).split()
    if args[0] in (*BINARIES, RELAY_BINARY) and args[1:1+len(status)] == status:
        base = status + base
    elif args[0] not in BINARIES:
        raise ValueError("Нестандартный процесс OpenVPN " + dev)
    if args[1:] not in (base, base + ["--learn-address", str(HOOK)]):
        raise ValueError("Нестандартный процесс OpenVPN " + dev)
    return pid, args[1:] != base


def active(dev):
    pid, hooked = process(dev)
    if pid and not hooked:
        raise ValueError("Обработчик скорости ещё не запущен для " + dev)
    return pid


def configured():
    names = [d for d in TUNNELS if (SERVER/(d+".conf")).exists()]
    return bool(names and SOCKET.is_socket() and all(dropin(d).is_file() for d in names))


def systemctl(*args):
    try:
        subprocess.run(["systemctl", *args], check=True, timeout=30, capture_output=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Не удалось настроить службу ограничителя OpenVPN") from exc


def old_hook(path):
    # The previously shipped learn-address script, byte for byte.
    return (path == HOOK and path.is_file() and not path.is_symlink() and
            hashlib.sha256(path.read_bytes()).hexdigest() ==
            "cf24c32b182ad261294abf2d0f5f129559d50fd79bdff05eaf4d8655556477bf")


def write_managed(path, body):
    import tempfile
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(body)
        os.fchmod(tmp.fileno(), 0o755 if path == HOOK else 0o644)
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def write_hook(body):
    write_managed(HOOK, body)


def configure(action, *, quiet=False):
    if action not in ("enable", "disable", "status"):
        raise ValueError("Неизвестное действие")
    devs = [d for d in TUNNELS if (SERVER/(d+".conf")).exists() or dropin(d).exists()]
    if action == "status":
        for dev in devs:
            label = "выключено"
            if dropin(dev).exists():
                try:
                    label = "активно" if active(dev) and SOCKET.is_socket() else "ожидает запуска"
                except queues.ERRORS:
                    label = "нужен перезапуск экземпляра"
            print(dev, "·", label)
        return
    if not devs or os.geteuid():
        raise ValueError("Проверьте установку OpenVPN и права root")
    files = {HOOK: CLIENT, SYSTEM/(UNIT+".socket"): LISTENER, SYSTEM/(UNIT+"@.service"): WORKER}
    for dev in devs:
        path = dropin(dev)
        if action == "enable":
            files[path] = override(program(dev))
        elif path.exists():
            if path.read_text() not in [override(p) for p in PROGRAMS]:
                raise ValueError("Чужая настройка " + str(path))
            files[path] = path.read_text()
    listener = SYSTEM / (UNIT + ".socket")
    worker = SYSTEM / (UNIT + "@.service")
    upgrade_worker = worker.is_file() and not worker.is_symlink() and worker.read_text() == OLD_WORKER
    migrate = listener.is_file() and not listener.is_symlink() and listener.read_text() == OLD_LISTENER
    for path, body in files.items():
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError("Чужая настройка " + str(path))
        if not path.exists():
            continue
        known = (path.read_text() == body or old_hook(path) or (migrate and path == listener)
                 or (upgrade_worker and path == worker))
        if path.stat().st_uid or path.stat().st_mode & 0o022 or not known:
            raise ValueError("Чужая настройка " + str(path))
    if action == "enable":
        created = []
        replaced = False
        worker_replaced = False
        unit = UNIT + ".socket"
        if migrate:
            def check_state(query):
                return subprocess.run(["systemctl", query, "--quiet", unit], timeout=10,
                                      capture_output=True).returncode == 0
            was_active = check_state("is-active")
            was_enabled = check_state("is-enabled")
        previous = HOOK.read_bytes() if old_hook(HOOK) else None
        try:
            for path, body in files.items():
                if path.exists():
                    continue
                path.parent.mkdir(mode=0o755, exist_ok=True)
                with path.open("x") as f:
                    created.append(path)
                    f.write(body)
                    os.fchmod(f.fileno(), 0o755 if path == HOOK else 0o644)
            if previous is not None:
                write_hook(CLIENT.encode())
            if upgrade_worker:
                write_managed(worker, WORKER.encode())
                worker_replaced = True
            if migrate:
                write_managed(listener, LISTENER.encode())
                replaced = True
            systemctl("daemon-reload")
            for dev in devs:
                text = subprocess.check_output(["systemctl", "show", "openvpn-server@"+dev,
                                                "-p", "ExecStart", "--value"], timeout=4, text=True)
                if f" --config {dev}.conf --learn-address {HOOK} ;" not in text:
                    raise ValueError("Другие настройки изменяют запуск OpenVPN " + dev)
            if replaced:
                systemctl("try-restart", UNIT+".socket")
            systemctl("enable", "--now", UNIT+".socket")
        except Exception:
            if previous is not None:
                write_hook(previous)
            if worker_replaced:
                write_managed(worker, OLD_WORKER.encode())
                systemctl("daemon-reload")
            if replaced:
                write_managed(listener, OLD_LISTENER.encode())
                systemctl("daemon-reload")
                if not was_enabled:
                    systemctl("disable", unit)
                systemctl("restart" if was_active else "stop", unit)
            if SYSTEM/(UNIT+".socket") in created:
                subprocess.run(["systemctl", "disable", "--now", UNIT+".socket"], timeout=15, capture_output=True)
            for path in reversed(created):
                path.unlink(missing_ok=True)
            if created:
                systemctl("daemon-reload")
            raise
    else:
        import az_clients as hub
        groups = hub.load(Path("/") / hub.STORE)
        if any(hub.needs_speed(groups[k]) and any(
                r["source"] == "openvpn" and not queues.revoked(r) for r in c["profiles"])
               for k, c in hub.cards(hub.inspect(Path("/")), groups).items() if k in groups):
            raise ValueError("Сначала снимите ограничения скорости OpenVPN")
        for dev in devs:
            dropin(dev).unlink(missing_ok=True)
        systemctl("daemon-reload")
        # A running OpenVPN still needs the hook and worker until its next restart.
        for dev in devs:
            try:
                if active(dev):
                    if not quiet:
                        print("После перезапуска OpenVPN повторите отключение для очистки.")
                    return
            except ValueError:
                continue
        if (SYSTEM/(UNIT+".socket")).exists():
            systemctl("disable", "--now", UNIT+".socket")
        for path in files:
            path.unlink(missing_ok=True)
        systemctl("daemon-reload")
    if not quiet:
        print("Изменения вступят в силу при следующем запуске OpenVPN. Службы VPN не перезапускались.")


def manual(action):
    """Remember an explicit opt-out. Internal rollback/uninstall is not a user preference."""
    if action == "status":
        return configure(action)
    if os.geteuid() or action not in ("enable", "disable"):
        raise ValueError("Проверьте действие и права root")
    with SETUP_LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        DISABLED.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if DISABLED.is_symlink() or (DISABLED.exists() and DISABLED.read_text() != OPT_OUT):
            raise ValueError("Неизвестный файл настройки скорости OpenVPN")
        configure(action)
        if action == "enable":
            DISABLED.unlink(missing_ok=True)
        elif not DISABLED.exists():
            with DISABLED.open("x") as stream:
                stream.write(OPT_OUT)


def setup(*, remove=False):
    """Installer only. Keep explicit CLI enable/disable deferred as before."""
    if not remove and os.path.lexists(DISABLED):
        print("Скорость OpenVPN отключена администратором.")
        return
    devs = [d for d in TUNNELS if (SERVER/(d+".conf")).exists()]
    if remove:
        devs = [d for d in devs if dropin(d).exists() or HOOK.exists()]
    if not devs:
        return
    # Validate all instances before changing any of them, including stopped ones.
    programs = {dev: program(dev) for dev in devs}
    pending = []
    for dev in devs:
        pid, hooked = process(dev)
        if pid and hooked == remove:
            pending.append(dev)
    if pending:
        print("⚠️ Настройка скорости прервёт соединения OpenVPN на несколько секунд. "
              "Клиенты смогут подключиться с прежними конфигами.", flush=True)
    configure("disable" if remove else "enable", quiet=True)
    if not remove and not SOCKET.is_socket():
        raise ValueError("Проверьте службу обработчика скорости OpenVPN")
    for dev in pending:
        pid, hooked = process(dev)
        if not pid or hooked != remove:
            continue
        unit = "openvpn-server@" + dev
        try:
            systemctl("try-restart", unit)
            new_pid, hooked = process(dev)
            if not new_pid or hooked == remove:
                raise ValueError("Проверьте запуск OpenVPN " + dev)
        except (ValueError, OSError):
            # Undo only our own override, never remove a foreign configuration.
            path = dropin(dev)
            if remove:
                systemctl("start", unit)
            elif not path.is_symlink() and path.read_text() == override(programs[dev]):
                path.unlink()
                systemctl("daemon-reload")
                systemctl("start", unit)
            raise
    if remove:
        if HOOK.exists():
            configure("disable", quiet=True)
        if HOOK.exists():
            raise ValueError("OpenVPN ещё использует обработчик AZ Hub")
    else:
        print("Обработчик скорости OpenVPN настроен.")


def after_update(dest) -> bool:
    """Run the deployed code only once the update has succeeded."""
    if dest != BASE:
        return True
    try:
        result = subprocess.run(["/usr/bin/python3", "-IB", dest / "az_ovpn_speed.py", "--install"])
        if not result.returncode:
            return True
    except OSError as exc:
        print(f"Не удалось запустить настройку OpenVPN. {exc}", file=sys.stderr)
    print("Скорость OpenVPN недоступна. Проверьте az-hub --ovpn-speed status.", file=sys.stderr)
    return False


def serial(value):
    if not re.fullmatch(r"[a-fA-F0-9]{1,2}(?::[a-fA-F0-9]{2}){0,31}|[a-fA-F0-9]{1,64}", value):
        raise ValueError("Неверный номер сертификата")
    return int(value.replace(":", ""), 16)


def refresh_limits(groups, cards):
    """Cover new leases during a worker outage. Called under the network lock."""
    if not RUNTIME.is_dir() or RUNTIME.is_symlink():
        return
    wanted = set()
    for key, group in groups.items():
        if group.get("deleting") or not any(speed.desired(group)):
            continue
        for row in cards.get(key, {}).get("profiles", []):
            if row["source"] != "openvpn" or row["certificate_record"] != "V":
                continue
            identity = f"{row['name']}/{serial(row['serial'])}"
            wanted.add(RUNTIME / ("limited-" + hashlib.sha256(identity.encode()).hexdigest()))
    current = {p for p in RUNTIME.glob("limited-*") if re.fullmatch("limited-[0-9a-f]{64}", p.name)}
    for path in wanted - current:
        with path.open("xb"):
            pass
    for path in current - wanted:
        path.unlink(missing_ok=True)


def state_file(dev):
    return speed.DIRECTORY / "openvpn" / (dev+".json")


def state(dev, ix, pid):
    path = state_file(dev)
    if path.exists():
        data = json.loads(path.read_bytes())
        if data["ix"] == ix and data["pid"] == pid:
            return data
    return dict(ix=ix, pid=pid, owners={})


def live_pairs(text):
    """Only a complete management reply can retire sessions. Never adopt by CN."""
    lines = [line.split("\t") for line in text.splitlines()]
    if not lines or lines[-1] != ["END"]:
        raise ValueError("Неполный ответ OpenVPN")
    header, = [line for line in lines if line[:2] == ["HEADER", "CLIENT_LIST"]]
    name = header.index("Common Name") - 1
    ip = header.index("Virtual Address") - 1
    return {(r[name], r[ip]) for r in lines if r[0] == "CLIENT_LIST"}


def snapshots():
    # OpenVPN waits for learn-address. Querying it from the event or while
    # holding the network lock would deadlock when clients reconnect.
    result = {}
    for dev in TUNNELS:
        path = state_file(dev)
        if not path.exists():
            continue
        try:
            import awg_stats
            data = json.loads(path.read_bytes())
            if not data["owners"]:
                continue
            text = awg_stats.ovpn_status(f"/run/openvpn-server/{dev}.sock")
            result[dev] = data, live_pairs(text)
        except (ImportError, *queues.ERRORS):
            continue
    return result


def prune(snapshots):
    for dev, (before, live) in snapshots.items():
        path = state_file(dev)
        if not path.exists() or json.loads(path.read_bytes()) != before:
            continue
        keep = {ip: owner for ip, owner in before["owners"].items() if (owner[0], ip) in live}
        if keep != before["owners"]:
            queues.store(path, dict(before, owners=keep))


def targets(row, cache):
    if row["certificate_record"] != "V" or not row["name"] or not configured():
        raise ValueError("Проверьте сертификат и обработчик скорости OpenVPN")
    if "openvpn" not in cache:
        entries = []
        for dev in TUNNELS:
            if not (SERVER/(dev+".conf")).exists():
                continue
            pid = active(dev)
            if pid:
                ix = queues.index(dev)
                data = state(dev, ix, pid)
                entries.extend((name, number, [dev, ix, 4, addr])
                               for addr, (name, number) in data["owners"].items())
        cache["openvpn"] = entries
    return [t for name, number, t in cache["openvpn"]
            if name == row["name"] and number == serial(row["serial"])]

def event(peer, dev, action, address, name, number, assigned):
    import az_clients as hub
    net = network(dev)
    ip = ipaddress.IPv4Address(address)
    if ip not in net:
        return True
    if action not in ("add", "update", "delete"):
        raise ValueError("Неверное событие OpenVPN")
    pid = active(dev)
    parent = next(line.split()[1] for line in (Path("/proc")/str(peer)/"status").read_text().splitlines()
                  if line.startswith("PPid:"))
    if not pid or int(parent) != pid:
        raise ValueError("Источник события не подтверждён")
    ix = queues.index(dev)
    data = state(dev, ix, pid)
    previous = data["owners"].pop(address, None)
    if action != "delete" and assigned == address and name and number:
        data["owners"][address] = [name, serial(number)]
    data["changed"] = time.monotonic_ns()
    queues.store(state_file(dev), data)
    guard = RUNTIME / (dev+"-"+address)
    groups = hub.load(Path("/") / hub.STORE)
    if not guard.exists() and not any(hub.needs_speed(g) for g in groups.values()):
        return True
    interfaces = {}
    cards = hub.cards(hub.inspect(Path("/"), interfaces=interfaces), groups)
    changed = {k for k, c in cards.items() if hub.needs_speed(groups.get(k, {}))
               and any(r["source"] == "openvpn" and [r["name"], serial(r["serial"])]
                       in (previous, data["owners"].get(address)) for r in c["profiles"])}
    if guard.exists():
        changed.add(guard.read_text())
    if not changed:
        return True
    failed = queues.sync(groups, cards, interfaces, only=changed,
                         lease=(dev, ix, address, data["owners"].get(address)))
    if guard.exists():
        card = cards.get(guard.read_text(), {})
        return any(r["source"] == "openvpn" and r["certificate_record"] == "V"
                   and [r["name"], serial(r["serial"])] == data["owners"].get(address)
                   for r in card.get("profiles", []))
    # After the old guard was retired, an unrelated missing profile on
    # the previous card cannot block a new unmetered owner of this address.
    current = data["owners"].get(address)
    return not failed or not any(
        r["source"] == "openvpn" and [r["name"], serial(r["serial"])] == current
        for key in failed for r in cards.get(key, {}).get("profiles", [])
    )


def serve():
    import pwd
    with socket.socket(fileno=0) as sock:
        sock.settimeout(1)
        pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != pwd.getpwnam("nobody").pw_uid:
            raise ValueError("Неверный пользователь OpenVPN")
        with sock.makefile("rb") as stream:
            msg = json.loads(stream.readline(2048))
        if not isinstance(msg, list) or len(msg) != 6 or not all(isinstance(s, str) for s in msg):
            raise ValueError("Неверный формат события")
        with queues.network_lock():
            ok = event(pid, *msg)
        sock.sendall(b"1" if ok else b"0")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        serve()
    elif sys.argv[1:] in (["--install"], ["--remove"]):
        try:
            with SETUP_LOCK.open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                setup(remove=sys.argv[1] == "--remove")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            sys.exit(f"Проверьте обработчик скорости OpenVPN. {exc}")
    else:
        sys.exit(2)
