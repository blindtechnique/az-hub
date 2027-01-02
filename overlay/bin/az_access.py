"""Reversible card and connection restrictions. No keys or stock units are edited."""
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time

import az_clients as registry
import az_connections
import az_access_network
import az_access_units
from az_access_network import (
    MARK as MARK, TABLE as TABLE, ccd as ccd, disconnect, marker as marker, networks, owned,
    peer_networks as peer_networks, single_address as single_address,
)
from az_access_units import (
    UNIT, code_dropins as code_dropins, code_policy as code_policy, existing_policy as existing_policy,
    timer_edits as timer_edits, timer_units as timer_units,
)

UTC = dt.timezone.utc
EMPTY = dict(until=0, paused=False)
MISSING_PROFILES = "Не все профили найдены"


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


def install_timer(directory: Path) -> None:
    az_access_units.install_timer(directory, run)


def firewall(targets, command=run):
    az_access_network.firewall(targets, command)


def openvpn(root, rows, blocked, policies=None):
    az_access_network.openvpn(root, rows, blocked, policies, run=run, disconnect=disconnect)


def wake():
    run("systemctl", "start", "--no-block", UNIT + ".service")


def wake_limited(directory: Path = Path("/run/az-hub/limits")) -> None:
    # CLI, Telegram and approved requests share the same oneshot. Leave slots
    # for at most two timer starts in 10s, even at the fast quota cadence.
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
        # Unregistered profiles keep their original ACL. A registered
        # profile with an explicit None is being released from its hold.
        rule = policies.get(registry.fingerprint("vless", pair), user.get("hub_access"))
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


def isolated_missing(report: dict) -> frozenset[str]:
    """Accept an explicit card scope only on an otherwise completed pass."""
    missing = report.get("missing_cards")
    cards = report.get("cards")
    if (report.get("errors") == [MISSING_PROFILES] and report.get("waiting_since") is None
            and report.get("pending") == [] and isinstance(cards, dict) and isinstance(missing, list)
            and missing and all(isinstance(k, str) and k in cards for k in missing)):
        return frozenset(missing)
    return frozenset()


def status(path, key, group=None):
    try:
        report = json.loads((path.parent/"access-status.json").read_bytes())
        if group is None:
            group = registry.load(path).get(key, {})
        info = {}
        if group.get("budget", {}).get("limit"):
            checked = registry.quota_module().checked_at(report, key, group)
            if checked:
                info["quota_checked"] = checked
        if not tracked_policy(group) and key not in report["cards"] and key not in report.get("pending", []):
            return {}
        expected = policy_revision(group)
        if report["errors"] or "missing_cards" in report:
            missing = isolated_missing(report)
            if not missing or key in missing:
                return dict(info, access_warning=" · ".join(report["errors"])[:350] or MISSING_PROFILES)
        if report.get("waiting_since") is not None:
            return dict(info, access_warning="Ожидается синхронизация VLESS. Обновите карточку через несколько секунд.")
        if report["cards"].get(key) == expected and 0 <= time.time()-report["time"] < 65:
            return dict(info, access_checked=report["time"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        info = {}
    return dict(info, access_warning="Применение ещё не подтверждено. Обновите карточку через несколько секунд.")


def _early_checks(cycle):
    # Use existing services, outside the registry and access locks. Regular
    # timers remain the fallback for failed requests or an upgrade in flight.
    # An elapsed timer stays active until its oneshot exits. Re-arm only
    # that timer, never restart an in-flight access or Xray operation.
    for wanted, action, unit in ((cycle.vless_hold, "start", "az-vless-sync.service"),
                                 (cycle.urgent, "restart", UNIT + ".quota.timer")):
        if wanted:
            try:
                run("systemctl", action, "--no-block", unit)
            except ValueError:
                print("AZ Hub · досрочная сверка недоступна · " + unit, file=sys.stderr)


def scheduled_sync(root, sync_speed):
    import az_metrics
    with az_metrics.measure(root, "access") as counts:
        result = _scheduled_sync(root, sync_speed)
        # Optional AWG continuity comes after enforcement, outside the registry lock.
        if root == Path("/") and (root / "var/lib/az-hub/recovery-awg.json").is_file():
            try:
                import az_recovery_network
                az_recovery_network.restore_missing(root)
            except (OSError, ValueError, TypeError, KeyError, ImportError, subprocess.SubprocessError):
                print("Проверьте правила AWG в разделе «Готовность резерва».", file=sys.stderr)
        speed = result.get("speed_warnings", ())
        counts["errors"] = int(bool(result.get("errors") or result.get("mt_warnings"))
                               or any(w != registry.SPEED_BUSY for w in speed))
        counts["deferred"] = (len(result.get("pending") or ()) + int(result.get("waiting_since") is not None)
                              + int(registry.SPEED_BUSY in speed))
        return result


def _scheduled_sync(root, sync_speed):
    """Apply ready profiles immediately. Retry incomplete boot passes without holding locks."""
    deadline = time.monotonic() + 35
    for attempt in range(11):
        cycle = registry.quota_module().Cycle()
        result = sync(root, cycle=cycle)
        if root != Path("/"):
            return result
        if os.getenv("INVOCATION_ID"):
            _early_checks(cycle)
        warnings = sync_speed(root)
        if warnings:
            result = dict(result, speed_warnings=warnings)
        missing = isolated_missing(result)
        global_failure = bool(result.get("errors")) and not missing
        if (root / "var/lib/az-hub/components/mt-policies.json").is_file():
            import az_mt_policy
            # pending only tracks removed cards. A change to an existing one
            # can still be awaiting Xray without errors during its grace period.
            ready = result.get("waiting_since") is None and not (global_failure or result.get("pending") or warnings)
            notices = az_mt_policy.sync(root, allow_resume=ready, skip_resume=missing)
            if notices:
                result = dict(result, mt_warnings=notices)
        if not (global_failure or warnings) or not os.getenv("INVOCATION_ID"):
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
        missing = isolated_missing(report)
        if missing:
            issues.append(f"Карточек с отсутствующими профилями — {len(missing)}. Проверьте их подключения")
        elif report.get("errors") or report.get("waiting_since") is not None:
            issues.append("изменения ещё не применены")
        stamp = report.get("time") if missing else last_success(report)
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
            parts.append(("частичная сверка " if missing else "последняя успешная сверка ") + date)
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


def sync(root, command=run, *, cycle=None):
    path = root / registry.STORE
    report = path.parent/"access-status.json"
    with path.with_suffix(".access.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        groups = registry.load(path)
        meter_errors = []
        old = json.loads(report.read_bytes()) if report.exists() else {}
        cycle = cycle or registry.quota_module().Cycle()
        if any(g.get("budget",{}).get("limit") for g in groups.values()):
            meter_errors = registry.quota_module().refresh(root, path, cycle=cycle, previous=old.get("quota"))
            groups = cycle.groups if cycle.groups is not None else registry.load(path)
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
        interfaces = cycle.interfaces
        inventory = cycle.inventory or registry.inspect(root, interfaces=interfaces)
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
        missing = sorted(k for k, g in active.items() if not g.get("deleting")
                         and registry.missing_refs(g, present))
        if missing and inventory["issues"]:
            # An incomplete inventory cannot prove which cards are affected.
            errors.append("Проверьте реестр профилей")
        managed = sorted(previous | kinds)
        removed = (set(old.get("cards", {})) | set(old.get("pending", []))) - set(cards)

        waiting = None

        def record(tracked, issues):
            # Keep the aggregate warning for monitoring and older readers.
            # Only a completed pass may isolate it and acknowledge removals.
            incomplete = bool(issues) or waiting is not None
            payload = dict(time=now, cards=cards, managed=sorted(tracked),
                           errors=issues + ([MISSING_PROFILES] if missing else []),
                           pending=sorted(removed) if incomplete else [])
            if missing and not incomplete:
                payload["missing_cards"] = missing
            receipt = cycle.receipt or old.get("quota")
            if receipt and any(g.get("budget", {}).get("limit") for g in active.values()):
                payload["quota"] = receipt
            if waiting is not None:
                payload["waiting_since"] = waiting
            if (payload["errors"] or waiting is not None) and last_success(old) is not None:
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
                    check_vless(root, {ref: policies.get(ref) for group in groups.values() for ref in group["refs"]})
            except AwaitingXray as exc:
                # A normal timer race is pending, never a successful enforcement.
                # Preserve the first timestamp even if another card changes.
                waiting = old.get("waiting_since", now)
                # A matrix edit (including removal of the final restriction)
                # needs the same prompt reconciliation as a quota hold. A sync
                # in flight may have read the old policy. Retry once at +5 s.
                # Never start a competing writer during an Xray transaction.
                if 0 <= now - waiting < 8 or cards != old.get("cards", {}):
                    cycle.urgent = True
                    cycle.vless_hold = not (root/"etc/antizapret-vless/pending.json").exists()
                if not 0 <= now - waiting < 45:
                    errors.append("vless — " + str(exc))
            except (ValueError, OSError, KeyError, TypeError) as exc:
                errors.append(kind + " — " + (str(exc) if type(exc) is ValueError else "проверьте службу и файлы"))
        if waiting is not None:
            return record(managed, errors)
        # A missing card cannot trigger pruning. The worker rechecks every
        # candidate's original keys and grace period under the registry lock.
        if root == Path("/") and not errors and any(due(g, now) and k not in missing for k, g in active.items()):
            try:
                import az_job_limits
                run("systemd-run", "--quiet", "--collect", "--no-block", "--unit=az-hub-prune",
                    *az_job_limits.properties("prune"), "--",
                    "/usr/bin/python3", "-IB", str(root/"opt/antizapret-awg/az_clients.py"), "access-prune")
            except ValueError:
                errors.append("Проверьте удаление в az-hub-prune.service")
        tracked = managed if errors else kinds
        # A fresh metering receipt needs its own time. Coalesce ACL-only heartbeats.
        if (not cycle.receipt and not errors and not missing and not old.get("errors")
                and "waiting_since" not in old and old.get("cards") == cards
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
