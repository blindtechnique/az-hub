"""Reversible card and connection restrictions. No keys or stock units are edited."""
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import tempfile
import time

import az_clients as registry
import az_connections

UTC = dt.timezone.utc
UNIT = "az-hub-access"
TABLE = "az_hub_access"
MARK = "# AZ Hub temporary hold "
EMPTY = dict(until=0, paused=False)


def selective_disconnect(root):
    # A release marker alone is insufficient if an administrator replaced Xray.
    current = root / "opt/antizapret-vless/current"
    try:
        digest = (current / "disconnect.sha256").read_text(encoding="ascii").strip()
        with (current / "xray").open("rb") as binary:
            return hashlib.file_digest(binary, "sha256").hexdigest() == digest
    except (OSError, UnicodeError):
        return False


def warnings(root, card):
    notices = []
    profiles = card["profiles"]
    if any("/" in row["source"] for row in profiles):
        interfaces = {}
        registry.inspect(root, interfaces=interfaces)
        try:
            networks(interfaces, {r["ref"] for r in profiles})
            if root == Path("/"):
                run("nft", "list", "tables")
        except (ValueError, OSError):
            notices.append("Проверьте адреса пиров и nftables. Блокировка WG/AWG может не примениться.")
    names = {row["name"] for row in profiles if row["source"] == "openvpn" and row["certificate_record"] == "V"}
    for folder in ("ccd","ccd2"):
        base = root/"etc/openvpn/server"/folder
        if names and (not base.is_dir() or base.resolve() != base
                      or any(not name or (base/name).is_symlink()
                             or ((base/name).exists() and not owned(base/name)) for name in names)):
            notices.append("Проверьте OpenVPN в " + folder + ". Существующие файлы могут помешать блокировке.")
    return notices


def change(root, groups, card, action, confirm, now=None):
    now = int(time.time() if now is None else now)
    rule = dict(card.get("access", EMPTY))
    temporary = card.get("temporary", False)
    original = action
    if action.startswith("temporary:"):
        action = action.split(":",1)[1]
        if action in ("pause","resume","unlimited","retain"):
            raise ValueError("Укажите срок временной карточки")
        temporary = True
    duration = re.fullmatch(r"\+?([0-9]{1,5})([mh]?)", action)
    stamp = now
    toggle = re.fullmatch(r"mode-(az|vpn)-(on|off)", action)
    connections = card.get("connection_rules", {})
    changes = []
    if original.startswith("matrix:"):
        connections, changes = az_connections.edit(card, original)
    elif toggle:
        if temporary and original.startswith("temporary:"):
            raise ValueError("Укажите срок временной карточки")
        mode, state = toggle.groups()
        disabled = set(rule.get("disabled_modes", []))
        if (mode in disabled) == (state == "off") and not any(mode in row for row in connections.values()):
            raise ValueError("Режим уже изменён. Обновите карточку.")
        # Explicit legacy CLI bulk operations also clear exceptions for this column.
        connections = {p: {k: v for k, v in row.items() if k != mode}
                       for p, row in connections.items() if row.keys() - {mode}}
        if state == "off":
            disabled.add(mode)
        else:
            disabled.discard(mode)
        if disabled:
            rule["disabled_modes"] = sorted(disabled)
        else:
            rule.pop("disabled_modes", None)
    elif action in ("pause", "resume"):
        rule["paused"] = action == "pause"
    elif action in ("unlimited","retain"):
        temporary = False
        if action == "unlimited":
            rule["until"] = 0
    elif duration and 1 <= int(duration[1]) <= 36500:
        if confirm:
            raw = confirm.partition(".")[0]
            if not raw.isdigit() or not 0 <= now - int(raw) <= 120:
                raise ValueError("Откройте план продления заново")
            stamp = int(raw)
        seconds = int(duration[1]) * {"":86400, "h":3600, "m":60}[duration[2]]
        rule["until"] = max(stamp, rule["until"]) + seconds
    elif re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", action):
        try:
            end = dt.date.fromisoformat(action) + dt.timedelta(days=1)
            rule["until"] = int(dt.datetime.combine(end, dt.time(), UTC).timestamp())
        except (ValueError, OverflowError):
            raise ValueError("Проверьте дату") from None
        if rule["until"] <= now:
            raise ValueError("Укажите сегодняшнюю или будущую дату UTC")
    else:
        raise ValueError("Введите от 1 до 36500 дней или дату ГГГГ-ММ-ДД")
    if rule["until"] > 253402300799:
        raise ValueError("Слишком большой срок")
    key = card["id"]
    token = registry.fingerprint("access", key, card["revision"], original, rule)[:24]
    if duration:
        token = str(stamp) + "." + token
    if not confirm:
        plan = dict(confirm=token, access=rule,
                    selective_disconnect=any(r["source"] == "vless" for r in card["profiles"]) and selective_disconnect(root),
                    delete_at=rule["until"]+3*86400 if temporary else None, profiles=card["profiles"], missing=card["missing"],
                    warnings=warnings(root, card), closed=registry.closed(dict(access=rule,budget=card.get("budget",{})), now))
        if rule["until"] != card.get("access", EMPTY)["until"]:
            earlier = [r["expires"] for r in card["profiles"] if r["source"].startswith("awg")
                       and r.get("expires") and (not rule["until"] or r["expires"] < rule["until"])]
            if earlier:
                date = dt.datetime.fromtimestamp(min(earlier), UTC).strftime("%d.%m.%Y %H:%M")
                plan["warnings"].append("У AWG есть отдельный срок. Продление карточки его не меняет. "
                                        f"Ближайшее удаление профиля {date} UTC.")
        if changes:
            plan["changes"] = changes
        if toggle and connections != card.get("connection_rules", {}):
            plan["warnings"].append("Общая команда заменит индивидуальные настройки столбца "
                                    + az_connections.MODES[toggle[1]] + " для всех протоколов.")
        return plan
    if not confirm.isascii() or not secrets.compare_digest(confirm, token):
        raise ValueError("Карточка изменилась. Повторите действие.")
    ensure_timer(root)
    group = groups.setdefault(key, dict(refs=[r["ref"] for r in card["profiles"]], description="", public=[]))
    if connections:
        group["connections"] = connections
    else:
        group.pop("connections", None)
    if temporary:
        group["temporary"] = True
    else:
        group.pop("temporary", None)
    if rule == EMPTY:
        group.pop("access", None)
    else:
        group["access"] = rule
    group["generation"] = secrets.token_hex(12)
    return dict(saved=True, id=key, access=rule, pending=True)


def run(*args, data=None):
    try:
        return subprocess.run(args, input=data, text=True, capture_output=True, timeout=12, check=True).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Не выполнена команда " + args[0]) from exc


def ensure_timer(root):
    if root != Path("/"):
        return
    install_timer(root / "etc/systemd/system")


def timer_units():
    return {
        "boot.service": """[Unit]
Description=AZ Hub temporary WG speed guard
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target az-hub-access.service
Wants=network-pre.target
ConditionPathExists=/opt/antizapret-awg/client-registry.json
ConditionPathExists=/etc/systemd/system/timers.target.wants/az-hub-access.timer
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB /opt/antizapret-awg/az_clients.py speed-boot
UMask=0077
TimeoutStartSec=10
[Install]
WantedBy=multi-user.target
""",
        "service": """[Unit]
Description=AZ Hub client access
After=local-fs.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB /opt/antizapret-awg/az_clients.py access-sync
UMask=0077
TimeoutStartSec=90
""",
        "timer": """[Unit]
Description=AZ Hub client access checks
[Timer]
OnBootSec=2s
OnUnitInactiveSec=10s
AccuracySec=1s
[Install]
WantedBy=timers.target
"""}


def code_policy(paths: bytes, *, boot: bool = False) -> bytes:
    # The script manifest can change between releases. Detect local edits
    # before replacing an older generated policy, including edits to the list.
    digest = hashlib.sha256(paths).hexdigest().encode()
    # Let the existing isolated helpers collect VLESS and OpenVPN counters.
    # Direct namespace entry no longer works without CAP_SYS_ADMIN.
    return (b"# Managed by AZ Hub access " + digest
            + b"\n[Service]\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n"
            + b"Environment=AZ_HUB_RESTRICTED_WORKER=access\n" + paths + b"\n"
            + (b"[Unit]\nConditionPathExists=\nConditionPathExists=/var/lib/az-hub/state/client-registry.json\n"
               b"ConditionPathExists=/etc/systemd/system/timers.target.wants/az-hub-access.timer\n"
               if boot else b""))


def existing_policy(path: Path) -> bytes | None:
    if not path.is_symlink():
        if not path.exists():
            return None
        if path.is_file():
            data = path.read_bytes()
            lines = data.splitlines()
            script = rb"-/opt/antizapret-awg/\w[\w.-]*"
            if data == code_policy(b"ReadOnlyPaths=/opt/antizapret-awg", boot=".boot." in path.parent.name):
                return data
            if (len(lines) == 5 and data == code_policy(lines[-1])
                    and re.fullmatch(rb"ReadOnlyPaths=" + script + rb"(?: " + script + rb")*", lines[-1])):
                return data
    raise ValueError("Конфликт настройки службы " + str(path))


def code_dropins(directory: Path) -> dict[Path, bytes]:
    # Older releases compare the unit bodies byte for byte, including during
    # recovery. Keep the new mount policy separate from those definitions.
    import az_job_limits
    paths = az_job_limits.code_paths().encode()
    result = {}
    for ext in ("service", "boot.service"):
        folder = directory / f"{UNIT}.{ext}.d"
        if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
            raise ValueError("Конфликт каталога службы " + folder.name)
        result[folder / "50-az-hub-code.conf"] = code_policy(paths, boot=ext == "boot.service" and paths == b"ReadOnlyPaths=/opt/antizapret-awg")
    return result


def timer_edits(directory: Path) -> list[tuple[Path, bytes, int]]:
    edits = [(path, body, 0o644) for path, body in code_dropins(directory).items()
             if existing_policy(path) != body]
    for ext, body in timer_units().items():
        path = directory / f"{UNIT}.{ext}"
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.read_bytes() != body.encode())):
            raise ValueError("Конфликт службы " + str(path))
        if not path.exists():
            edits.append((path, body.encode(), 0o644))
    # Validate both services before creating anything. The unprivileged
    # /etc view of the limits worker must not require even a mkdir on retry.
    for path, _, _ in edits:
        if path.parent != directory and not path.parent.exists():
            path.parent.mkdir(mode=0o755, exist_ok=True)
    return edits


def install_timer(directory):
    edits = timer_edits(directory)
    for path, data, mode in edits:
        # Publish only complete definitions without replacing foreign files.
        with tempfile.TemporaryDirectory(dir=path.parent, prefix=".az-hub-access-") as tmp:
            source = Path(tmp) / "new"
            source.write_bytes(data)
            source.chmod(mode)
            if path.parent != directory and existing_policy(path) is not None:
                os.replace(source, path)
            else:
                os.link(source, path)
    if not edits:
        try:
            run("systemctl", "is-enabled", UNIT + ".boot.service")
            run("systemctl", "is-enabled", UNIT + ".timer")
            run("systemctl", "is-active", UNIT + ".timer")
            return
        except ValueError:
            pass
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", UNIT + ".boot.service")
    run("systemctl", "enable", "--now", UNIT + ".timer")


def wake():
    run("systemctl", "start", "--no-block", UNIT + ".service")


def wake_limited(directory: Path = Path("/run/az-hub/limits")) -> None:
    # CLI, Telegram and approved requests share the same oneshot. Leave slots
    # for the 10s timer and recovery. The timer also picks up coalesced edits.
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError
    fd = os.open(directory / "wake", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+", encoding="ascii") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        now = time.monotonic()
        try:
            recent = [t for t in map(float, stream.read().split()) if 0 <= now - t < 11]
        except ValueError:
            # A partial runtime record must not invalidate an already saved edit.
            recent = []
        if len(recent) >= 3:
            return
        wake()
        stream.seek(0)
        stream.truncate()
        stream.write(" ".join(map(str, recent + [now])))


def peer_networks(source, iface, text, blocked=()):
    entries = []
    for section in re.split(r"(?im)^\s*\[peer\]\s*(?:#.*)?$", text)[1:]:
        pairs = re.findall(r"(?im)^[ \t]*(publickey|allowedips)[ \t]*=[ \t]*([^#\n]+)", section)
        keys = [v.strip() for k,v in pairs if k.lower() == "publickey"]
        addresses = [a.strip() for k,v in pairs if k.lower() == "allowedips" for a in v.split(",")]
        if len(keys) != 1:
            raise ValueError("Неоднозначный ключ " + iface)
        ref = registry.fingerprint(source, keys[0])
        if ref in blocked and not addresses:
            raise ValueError("Нет адреса " + iface)
        entries.extend((ref, ipaddress.ip_network(a, strict=False)) for a in addresses)
    return entries


def single_address(iface, ref, net, entries):
    if net.num_addresses != 1 or any(other != ref and n.version == net.version and n.overlaps(net)
                                     for other, n in entries):
        raise ValueError("Пересечение адресов " + iface)
    return iface, net.version, str(net.network_address)


def networks(interfaces, blocked):
    targets = set()
    for source, (iface, text) in interfaces.items():
        entries = peer_networks(source, iface, text, blocked)
        for ref, net in entries:
            if ref in blocked:
                targets.add(single_address(iface, ref, net, entries))
    return sorted(targets)


def firewall(targets, command=run):
    tables = command("nft", "list", "tables").splitlines()
    exists = "table inet " + TABLE in tables
    tag = "AZ-Hub-access-v1-" + registry.fingerprint(targets)
    lines = []
    if exists:
        current = command("nft", "list", "table", "inet", TABLE)
        if not re.search(r'^\s*comment "AZ-Hub-access-v1-[0-9a-f]{64}"', current, re.M):
            raise ValueError("Чужая таблица nft")
        expected = [f'{direction} "{iface}" {"ip" if version == 4 else "ip6"} {address} {ip} drop'
                    for iface, version, ip in targets
                    for direction,address in (("iifname","saddr"),("oifname","daddr"))]
        if (targets and tag in current and current.count(" drop") == len(expected)
                and all(line in current for line in expected)
                and "hook prerouting" in current and "hook postrouting" in current):
            return
        lines.append("delete table inet " + TABLE)
    if targets:
        lines.append('create table inet ' + TABLE + ' { comment "' + tag + '"; }')
        for chain, interface, addr, priority in (("prerouting","iifname","saddr",-310),
                                                  ("postrouting","oifname","daddr",-150)):
            lines.append(f"add chain inet {TABLE} {chain} {{ type filter hook {chain} priority {priority}; }}")
            for iface, version, ip in targets:
                family = "ip" if version == 4 else "ip6"
                lines.append(f'add rule inet {TABLE} {chain} {interface} "{iface}" {family} {addr} {ip} drop')
    if lines:
        command("nft", "-f", "-", data="\n".join(lines)+"\n")


def disconnect(path, denied):
    if not denied or not path.exists():
        return
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(2)
        sock.connect(str(path))
        with sock.makefile("rb") as stream:
            def lines():
                deadline = time.monotonic()+4
                while time.monotonic() < deadline:
                    line = stream.readline(65536)
                    if not line:
                        break
                    yield line.decode(errors="replace").strip()
                raise ValueError("Нет ответа OpenVPN")
            sock.sendall(b"status 3\n")
            active = set()
            for line in lines():
                if line == "END":
                    break
                if line.startswith("CLIENT_LIST\t"):
                    active.add(line.split("\t")[1])
                if line.startswith("ERROR:"):
                    raise ValueError("Ошибка статуса OpenVPN")
            for name in sorted(denied & active):
                sock.sendall(("kill "+name+"\n").encode())
                for line in lines():
                    if line.startswith("SUCCESS:"):
                        break
                    if line.startswith("ERROR:"):
                        raise ValueError("Не отключена сессия OpenVPN")


def marker(ref):
    return (MARK + ref + "\ndisable\n").encode()


def owned(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 128:
        return False
    return bool(re.fullmatch(re.escape(MARK.encode()) + rb"[0-9a-f]{64}\ndisable\n", path.read_bytes()))


def ccd(directory, denied):
    if directory.resolve() != directory or not directory.is_dir():
        raise ValueError("Недоступен " + directory.name)
    # Publish a complete file exclusively. A pre-existing file always wins.
    conflicts = []
    for name, ref in denied.items():
        path = directory / name
        if owned(path) and path.read_bytes() == marker(ref):
            continue
        # OpenVPN falls back to DEFAULT only when there is no per-name file.
        # A denied client receives no routes. Removing our file restores that fallback.
        if path.exists() or path.is_symlink():
            conflicts.append(name)
            continue
        with tempfile.NamedTemporaryFile(dir=directory) as tmp:
            tmp.write(marker(ref))
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o644)
            os.link(tmp.name, path)
    for path in directory.iterdir():
        if path.name not in denied and owned(path):
            path.unlink()
    if conflicts:
        raise ValueError("Свои настройки OpenVPN в " + directory.name + ". Запрет применён не полностью")


def openvpn(root, rows, blocked, policies=None):
    base = root / "etc/openvpn/server"
    if base.resolve() != base:
        raise ValueError("Нестандартный путь OpenVPN")
    valid = [r for r in rows if r["source"] == "openvpn" and r["certificate_record"] == "V"]
    denied_by_mode = {"az": {}, "vpn": {}}
    for r in valid:
        for key in registry.profile_modes(r):
            if r["ref"] in blocked or key in ((policies or {}).get(r["ref"]) or {}).get("disabled_modes", []):
                name = r["name"]
                if (not name or name == "DEFAULT" or not re.fullmatch(r"[a-zA-Z0-9_.@-]+", name)
                        or sum(x["name"] == name for x in valid) != 1):
                    raise ValueError("Неоднозначное имя OpenVPN")
                denied_by_mode[key][name] = r["ref"]
    sockets = []
    errors = []
    for key, mode, folder in (("az","antizapret","ccd"), ("vpn","vpn","ccd2")):
        denied = denied_by_mode[key]
        if denied and not any((base/(mode+"-"+p+".conf")).exists() for p in ("udp","tcp")):
            errors.append("Нет штатных конфигураций OpenVPN " + mode)
        try:
            ccd(base / folder, denied)
        except (ValueError, OSError) as exc:
            errors.append(str(exc))
        for proto in ("udp","tcp"):
            unit = mode+"-"+proto
            config = base/(unit+".conf")
            if not config.exists() or not denied:
                continue
            lines = [line.split("#")[0].split() for line in config.read_text().splitlines()]
            address = "/run/openvpn-server/"+unit+".sock"
            if ([x[1:] for x in lines if x[:1] == ["client-config-dir"]] not in
                    ([[folder]], [["/etc/openvpn/server/"+folder]])
                    or ["management", address, "unix"] not in lines):
                errors.append("Нестандартный OpenVPN " + unit)
                continue
            path = root/address[1:]
            if not path.exists() and root == Path("/") and (root/"run/systemd/system").is_dir():
                try:
                    run("systemctl", "is-active", "openvpn-server@"+unit)
                except ValueError:
                    continue
                errors.append("Нет сокета " + unit)
            sockets.append((path, base / folder, denied))
    for path, directory, denied in sockets:
        try:
            # Never disconnect a name we cannot safely keep suspended.
            effective = {name for name, ref in denied.items()
                         if directory.resolve() == directory and owned(directory/name)
                         and (directory/name).read_bytes() == marker(ref)}
            disconnect(path, effective)
        except (OSError, ValueError):
            errors.append("Проверьте сокет " + path.name)
    if errors:
        raise ValueError(", ".join(errors))


class AwaitingXray(ValueError):
    """The independent Xray timer has not confirmed the latest ACL yet."""


def check_vless(root, policies):
    directory = root / "etc/antizapret-vless"
    pending = directory / "pending.json"
    # VLESS journals intent before stopping Xray and clears it only after
    # activation or rollback. Use the same bounded wait as an unapplied ACL.
    if pending.exists():
        raise AwaitingXray("Ожидается завершение применения VLESS")
    state = json.loads((directory/"state.json").read_bytes())
    raw = (directory/"server.json").read_bytes()
    server = json.loads(raw)
    if root == Path("/"):
        try:
            run("systemctl", "is-active", "az-vless-sync.timer")
            run("systemctl", "is-active", "az-vless.service")
        except ValueError:
            # A restart may have begun during either systemctl call.
            if pending.exists():
                raise AwaitingXray("Ожидается завершение применения VLESS") from None
            raise
        marker = json.loads((directory/"active.json").read_bytes())
        if marker.get("config") != hashlib.sha256(raw).hexdigest() or pending.exists():
            raise AwaitingXray("Xray ещё не подтвердил применение")
    live = [{client.get("id") for client in inbound.get("settings", {}).get("clients", [])}
            for inbound in server["inbounds"]]
    for user in state["users"].values():
        pair = [user["az"], user["vpn"]]
        rule = policies.get(registry.fingerprint("vless", pair))
        quota = user.get("quota", {})
        exhausted = quota.get("limit", 0) and quota.get("up", 0)+quota.get("down", 0) >= quota["limit"]
        expired = user.get("expires") and user["expires"] <= time.time()
        allowed = not (registry.closed({"access":rule or {}}) or exhausted or expired)
        disabled = (rule or {}).get("disabled_modes", [])
        expected = {user[m] for m in ("az","vpn") if m not in disabled} if allowed else set()
        if rule != user.get("hub_access") or not live or any(ids.intersection(pair) != expected for ids in live):
            raise AwaitingXray("Ожидается синхронизация VLESS")


def tracked_policy(group):
    return bool(registry.effective(group) or group.get("connections") or group.get("budget", {}).get("limit"))


def policy_revision(group, now=None):
    fields = (registry.effective(group), group.get("refs"), registry.closed(group, now))
    if group.get("connections"):
        return registry.fingerprint(*fields, group["connections"])
    return registry.fingerprint(*fields)


def status(path, key):
    try:
        report = json.loads((path.parent/"access-status.json").read_bytes())
        group = registry.load(path).get(key, {})
        if not tracked_policy(group) and key not in report["cards"] and key not in report.get("pending", []):
            return {}
        expected = policy_revision(group)
        if report["errors"]:
            return dict(access_warning=" · ".join(report["errors"])[:350])
        if report.get("waiting_since") is not None:
            return dict(access_warning="Ожидается синхронизация VLESS. Обновите карточку через несколько секунд.")
        if report["cards"].get(key) == expected and time.time()-report["time"] < 65:
            return dict(access_checked=report["time"])
    except (OSError, ValueError, KeyError):
        pass
    return dict(access_warning="Применение ещё не подтверждено. Обновите карточку через несколько секунд.")


def scheduled_sync(root, sync_speed):
    """Apply ready profiles immediately. Retry incomplete boot passes without holding locks."""
    deadline = time.monotonic() + 35
    for attempt in range(11):
        result = sync(root)
        if root != Path("/"):
            return result
        warnings = sync_speed(root)
        if warnings:
            result = dict(result, speed_warnings=warnings)
        if (root / "var/lib/az-hub/components/mt-policies.json").is_file():
            import az_mt_policy
            # pending only tracks removed cards. A change to an existing one
            # can still be awaiting Xray without errors during its grace period.
            ready = result.get("waiting_since") is None and not (result.get("errors") or result.get("pending") or warnings)
            notices = az_mt_policy.sync(root, allow_resume=ready)
            if notices:
                result = dict(result, mt_warnings=notices)
        if not (result.get("errors") or warnings) or not os.getenv("INVOCATION_ID"):
            return result
        if attempt == 10 or time.monotonic() + 2 >= deadline:
            return result
        try:
            state = subprocess.run(["systemctl", "is-system-running"], capture_output=True,
                                   text=True, timeout=2).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return result
        if state not in ("initializing", "starting"):
            return result
        # Both operations have released their locks. Re-read cumulative counters
        # and the current registry, never replay a user's quota or speed change.
        time.sleep(2)


def last_success(report):
    if report.get("errors") or report.get("waiting_since") is not None:
        return report.get("last_success")
    return report.get("time")


def doctor(root, now, command=subprocess.run):
    """Report only enforcement health, without client identifiers or raw errors."""
    path = root / registry.STORE
    status_path = path.parent / "access-status.json"
    try:
        guard = root / "run/az-hub/speed/boot.json"
        if guard.exists():
            return False, "WG/AWG ожидает восстановления скорости · проверьте az-hub-access.service"
        report = json.loads(status_path.read_bytes()) if status_path.exists() else {}
        if not isinstance(report, dict):
            raise ValueError()
        if not any(report.get(k) for k in ("cards", "pending", "errors", "managed")):
            if not any(tracked_policy(g)
                       for g in registry.load(path).values()):
                return None
        timer = command(["systemctl", "is-active", "--quiet", UNIT + ".timer"],
                        capture_output=True, timeout=3).returncode == 0
        result = command(["systemctl", "show", "--value", "-p", "Result", UNIT + ".service"],
                         capture_output=True, text=True, timeout=3)
        issues = []
        if not timer:
            issues.append("таймер неактивен")
        if result.returncode or result.stdout.strip() != "success":
            issues.append("проверьте службу")
        if report.get("errors") or report.get("waiting_since") is not None:
            issues.append("изменения ещё не применены")
        stamp = last_success(report)
        if stamp is None:
            issues.append("нет успешной сверки")
        else:
            if not 0 <= now - stamp <= 300:
                issues.append("данные устарели или сбиты часы")
            date = dt.datetime.fromtimestamp(stamp, UTC).strftime("%d.%m.%Y %H:%M:%S UTC")
        parts = issues.copy()
        if timer:
            parts.append("таймер активен")
        if stamp is not None:
            parts.append("последняя успешная сверка " + date)
        return not issues, " · ".join(parts)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, subprocess.SubprocessError):
        return False, "не удалось проверить таймер или прочитать результат сверки"


def _restored_peers(root, path, groups, rows):
    """A later loss of a returned key must require a fresh revocation."""
    expired = {ref for g in groups.values() for ref in g.get("expired_awg", {})}
    if not expired or not any(r["ref"] in expired for r in rows):
        return
    with registry.writer(path, blocking=False):
        latest = registry.load(path)
        present = {r["ref"] for r in registry.inspect(root)["records"] if r["source"].startswith("awg")}
        changed = False
        for g in latest.values():
            receipts = g.get("expired_awg", {})
            for ref in receipts.keys() & present:
                del receipts[ref]
                changed = True
            if not receipts:
                g.pop("expired_awg", None)
        if changed:
            registry.save(path, latest)


def sync(root, command=run):
    path = root / registry.STORE
    report = path.parent/"access-status.json"
    with path.with_suffix(".access.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        groups = registry.load(path)
        meter_errors = []
        if any(g.get("budget",{}).get("limit") for g in groups.values()):
            meter_errors = registry.quota_module().refresh(root,path)
            groups = registry.load(path)
        old = json.loads(report.read_bytes()) if report.exists() else {}
        if not path.exists() and old.get("managed"):
            raise ValueError("Реестр недоступен. Сохраняю ранее применённые запреты")
        now = int(time.time())
        active = {k:g for k,g in groups.items() if tracked_policy(g)}
        cards = {k:policy_revision(g, now) for k,g in active.items()}
        owners = {r:g for g in active.values() for r in g["refs"]}
        blocked = {r for g in active.values() if registry.closed(g, now) for r in g["refs"]}
        previous = set(old.get("managed", []))
        if root != Path("/") and command is run:
            raise ValueError("Для применения нужен корень установленной системы")
        if not active and not previous:
            if old.get("cards") or old.get("errors") or old.get("pending"):
                report.unlink()
            return dict(errors=[])
        interfaces = {}
        inventory = registry.inspect(root, interfaces=interfaces)
        rows = inventory["records"]
        policies = {r["ref"]:registry.profile_access(owners[r["ref"]], r) for r in rows if r["ref"] in owners}
        kinds = {("openvpn" if r["source"] == "openvpn" else "vless" if r["source"] == "vless" else "wg")
                 for r in rows if r["ref"] in policies}
        errors = list(meter_errors)
        try:
            _restored_peers(root, path, groups, rows)
        except (OSError, ValueError):
            errors.append("Не удалось обновить отметки об истечении срока AWG")
        # A receipt is only evidence for an absent key. Restored peers always
        # take their original policy, even if a previous timer revoked them.
        present = set(policies)
        if any(registry.missing_refs(g, present) for g in active.values() if not g.get("deleting")):
            errors.append("Не все профили найдены")
        managed = sorted(previous | kinds)
        removed = (set(old.get("cards", {})) | set(old.get("pending", []))) - set(cards)

        waiting = None

        def record(tracked, issues):
            payload = dict(time=now, cards=cards, managed=sorted(tracked), errors=issues,
                           pending=sorted(removed) if issues or waiting is not None else [])
            if waiting is not None:
                payload["waiting_since"] = waiting
            if (issues or waiting is not None) and last_success(old) is not None:
                payload["last_success"] = last_success(old)
            # Atomic JSON, private to root. Keep the cleanup obligation across crashes.
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
                tmp.write(json.dumps(payload).encode())
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, report)
            return payload
        if set(managed) != previous or old.get("cards") != cards:
            record(managed, ["Идёт применение"])
        for kind in managed:
            try:
                if kind == "wg":
                    if inventory["issues"] and any("wg" in i or "interface" in i for i in inventory["issues"]):
                        raise ValueError("Проверьте конфиги WG/AWG")
                    denied = {r["ref"] for r in rows if "/" in r["source"] and
                              set(registry.profile_modes(r)).intersection((policies.get(r["ref"]) or {}).get("disabled_modes", []))}
                    firewall(networks(interfaces, blocked | denied), command)
                elif kind == "openvpn":
                    if any("openvpn" in i for i in inventory["issues"]):
                        raise ValueError("Проверьте реестр сертификатов")
                    openvpn(root, rows, blocked, policies)
                elif kind == "vless":
                    check_vless(root, policies)
            except AwaitingXray as exc:
                # A normal timer race is pending, never a successful enforcement.
                # Preserve the first timestamp even if another card changes.
                waiting = old.get("waiting_since", now)
                if not 0 <= now - waiting < 45:
                    errors.append("vless — " + str(exc))
            except (ValueError, OSError, KeyError, TypeError) as exc:
                errors.append(kind + " — " + (str(exc) if type(exc) is ValueError else "проверьте службу и файлы"))
        if waiting is not None:
            return record(managed, errors)
        if root == Path("/") and not errors and any(due(g, now) for g in active.values()):
            try:
                import az_job_limits
                run("systemd-run", "--quiet", "--collect", "--no-block", "--unit=az-hub-prune",
                    *az_job_limits.properties("prune"), "--",
                    "/usr/bin/python3", "-IB", str(root/"opt/antizapret-awg/az_clients.py"), "access-prune")
            except ValueError:
                errors.append("Проверьте удаление в az-hub-prune.service")
        tracked = managed if errors else kinds
        # Refresh the health timestamp without rewriting the report every tick.
        if (not errors and not old.get("errors") and "waiting_since" not in old and old.get("cards") == cards
                and previous == set(tracked) and 0 <= now-old.get("time",0) < 30):
            return old
        return record(tracked, errors)


def due(group, now):
    return bool(group.get("temporary") and group["access"]["until"]+3*86400 <= now)


def removal_jobs(group, inventory):
    """Only original credentials. Stock WG removes both modes in one call."""
    rows = inventory["records"]
    refs = set(group["refs"])
    if inventory["issues"] or any(d.get("pending") for d in group.get("devices",{}).values()):
        raise ValueError("Проверьте реестр и незавершённые операции устройств")
    if not group.get("deleting") and registry.missing_refs(group, {r["ref"] for r in rows}):
        raise ValueError("Не все исходные ключи найдены")
    jobs = {}
    for row in rows:
        if row["ref"] not in refs or row.get("certificate_record") in ("R","E"):
            continue
        name, svc = row["name"], registry.service(row)
        if not name or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}",name):
            raise ValueError("Имя требует ручной проверки")
        if svc in ("vanilla", "ovpn") and (name.startswith(("vpn-", "antizapret-")) or any(
                r["name"] != name and registry.service(r) == svc and r.get("certificate_record", "V") == "V"
                and (r["name"] or "").removeprefix("antizapret-").removeprefix("vpn-") == name
                for r in rows)):
            raise ValueError("Проверьте префикс имени штатного клиента")
        matches = [r for r in rows if r["name"] == name and registry.service(r) == svc
                   and r.get("certificate_record","V") == "V"]
        if not all(r["ref"] in refs for r in matches):
            raise ValueError("Одноимённый ключ принадлежит другой карточке")
        if svc == "vanilla":
            if sorted(r["source"] for r in matches) != ["wg/antizapret","wg/vpn"]:
                raise ValueError("Штатная пара WG неполна")
        elif len(matches) != 1:
            raise ValueError("Неоднозначный профиль")
        jobs[svc,name] = row
    return jobs


def router_certificate(root, name, *, new=False):
    """Check stock identities before calling client.sh, which also supports renewal."""
    if not re.fullmatch("azd[0-9a-f]{12}", name):
        raise ValueError("Недопустимое имя устройства OpenVPN")
    pki = root / "etc/openvpn/easyrsa3/pki"
    # Missing server files cause initOpenVPN to recreate the entire PKI.
    for rel in ("ca.crt", "private/ca.key", "issued/antizapret-server.crt",
                "private/antizapret-server.key", "index.txt", "serial"):
        path = pki / rel
        if path.resolve() != path or not path.is_file() or not path.stat().st_size:
            raise ValueError("Проверьте центр сертификации OpenVPN. Выпуск остановлен.")
    inventory = registry.inspect(root)
    if any("openvpn" in i or "index.txt" in i for i in inventory["issues"]):
        raise ValueError("Проверьте реестр сертификатов OpenVPN")
    rows = [r for r in inventory["records"] if r["source"] == "openvpn" and r["name"] and
            r["name"].removeprefix("antizapret-").removeprefix("vpn-") == name]
    if new:
        paths = [pki/"issued"/(name+".crt"), pki/"private"/(name+".key"), pki/"reqs"/(name+".req")]
        folder = root/"root/antizapret/client/openvpn"
        if (rows or any(os.path.lexists(p) for p in paths) or
                any(folder.glob("*/*-"+name+"*.ovpn"))):
            raise ValueError("Устройство уже имеет файлы OpenVPN. Перевыпуск запрещён.")
        if not (root/"etc/openvpn/server/antizapret-udp.conf").is_file():
            raise ValueError("Не настроен OpenVPN UDP для AntiZapret")
        return
    if len(rows) != 1 or rows[0]["name"] != name or rows[0]["certificate_record"] != "V":
        raise ValueError("Не найден однозначный действующий сертификат роутера")
    return rows[0]


def router_command(root, name, expected, authorize):
    if root != Path("/"):
        raise ValueError("Выпуск и отзыв доступны только в установленной системе")
    with (root/"run/antizapret-client.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        row = router_certificate(root, name, new=not expected)
        if authorize:
            authorize()
        if expected:
            if row["ref"] != expected:
                raise ValueError("Сертификат роутера изменился")
            remove_one(root, "ovpn", name, row)
            return
        subprocess.run(["/root/antizapret/client.sh", "1", name, "3650"], timeout=300, check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return router_certificate(root, name)["ref"]


def remove_one(root, svc, name, row):
    if root != Path("/"):
        raise ValueError("Отзыв доступен только на установленной системе")
    if svc in ("ovpn","vanilla"):
        if name.startswith(("vpn-","antizapret-")):
            raise ValueError("Проверьте префикс имени штатного клиента")
        if svc == "ovpn":
            cert = root/"etc/openvpn/easyrsa3/pki/issued"/(name+".crt")
            serial = run("openssl","x509","-noout","-serial","-in",str(cert)).strip().partition("=")[2]
            if int(serial,16) != int(row["serial"],16):
                raise ValueError("Сертификат заменён")
        subprocess.run(["/root/antizapret/client.sh","2" if svc=="ovpn" else "5",name],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=100, check=True)
    else:
        cmd = ["az-vless","delete",name] if svc=="vless" else ["awg-client","del",name,svc]
        registry.device_command(root,cmd,row["ref"])


def retire_card(root, groups, key, inventory):
    """Keep EasyRSA history hidden, without reserving any other client's serials."""
    group = groups[key]
    if removal_jobs(group, inventory):
        raise ValueError("Остались действующие ключи")
    from az_registry_delete import save_unlinked
    archived = [r["ref"] for r in inventory["records"] if r["ref"] in group["refs"]
                and r.get("certificate_record") in ("R", "E")]
    del groups[key]
    if archived:
        groups[key] = dict(refs=archived, description="", public=[], retired=True)
    save_unlinked(root, root / registry.STORE, groups, {key: group})


def prune(root, remove=remove_one):
    """Serialize with renew/merge. Re-read under lock before irreversible work."""
    import contextlib
    path = root / registry.STORE
    removed = 0
    errors = []
    for key, candidate in registry.load(path).items():
        if not due(candidate,time.time()):
            continue
        try:
            with contextlib.ExitStack() as stack:
                def lock(file):
                    stream = stack.enter_context(file.open("a"))
                    fcntl.flock(stream,fcntl.LOCK_EX | fcntl.LOCK_NB)
                lock(path.with_suffix(".actions.lock"))
                lock(path.with_suffix(".lock"))
                groups = registry.load(path)
                group = groups.get(key,{})
                if not due(group,time.time()):
                    continue
                from az_registry_store import check_proxy_detach
                from az_identity import client_id
                check_proxy_detach(root, key, client_id(key, group), pruning=True)
                jobs = removal_jobs(group,registry.inspect(root))
                if any(svc in ("vanilla","ovpn") for svc,_ in jobs):
                    lock(root/"run/antizapret-client.lock")
                if not group.get("deleting"):
                    group["deleting"] = True
                    registry.save(path,groups)
                for (svc,name), row in jobs.items():
                    fresh = removal_jobs(group,registry.inspect(root)).get((svc,name))
                    if not fresh or fresh["ref"] != row["ref"]:
                        raise ValueError("Ключ изменился")
                    remove(root,svc,name,row)
                retire_card(root, groups, key, registry.inspect(root))
                removed += 1
        except (ValueError,OSError,subprocess.SubprocessError) as exc:
            detail = str(exc) if type(exc) is ValueError else "проверьте команды протоколов и блокировки"
            errors.append("Карточка "+key+" — "+detail)
    return dict(removed=removed,errors=errors)
