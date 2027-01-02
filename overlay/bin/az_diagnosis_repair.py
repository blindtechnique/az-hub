"""One reversible Doctor operation. Unit names and health probes are server-owned."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

import az_diagnosis_route as route
from az_diagnosis_route import Refused, command

STORE = Path("var/lib/az-hub/components")
BACKUP = STORE / "doctor-before.json"
PENDING = STORE / "doctor-pending.json"
STALE = "Состояние изменилось. Повторите диагностику и откройте новый план."
RECOVER = "Откат не подтверждён. Сверьте состояние службы с /var/lib/az-hub/components/doctor-pending.json."
RELOAD_HINT = ("systemd ещё не перечитал настройки служб. Проверьте изменения и выполните в консоли сервера\n"
               "systemctl daemon-reload\nЗатем нажмите «Проверить ещё раз».")
SYNC_TIMER = "az-vless-sync.timer"
# Only the exact installed templates from page_setup and units. Do not start
# a unit just because it has the right name or listens on the expected port.
TEMPLATES = {
    "page": "781db0ceb35f9da6ad27369575ce7f803df833c810710a738df12cfb115a35bf",
    "feed": "80816ec19f2a1ca3d8dd2e1cc5e9a7b4d7ce9927d391474369f0910033563cfd",
    "vless": "749ce7ea27d76f45d933a604a62db74e34d66f246c66bfa2836e98580a33d62b",
    "xray_dns": "009c11a8fbfbe5c4360fa9b369e640d25339d4472d6edf0d32a5d771747455d7",
}
UNITS = {"az": "kresd@1.service", "vpn": "kresd@2.service",
         "page": "az-hub-page.socket", "feed": "az-vless-feed.socket", "vless": "az-vless.service"}
TITLES = {"az": "DNS AntiZapret", "vpn": "DNS полного VPN", "vless": "Xray",
          "page": "Страница подключения", "feed": "Подписки VLESS"}
# The private DNS unit is static, PartOf Xray and never an IPC operation.
SERVICES = dict(UNITS, xray_dns="az-vless-dns.service")
PROPS = ("Id", "LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath", "DropInPaths",
         "InvocationID", "StateChangeTimestampMonotonic", "NeedDaemonReload", "CanStart", "CanStop", "Job",
         "MainPID", "NConnections", "TriggeredBy", "Listen", "PartOf", "BoundBy", "ConsistsOf", "RequiredBy")


def service_info(root, unit):
    result = route.command(root, "systemctl", "show", "--property=ActiveState,LoadState,NRestarts", unit)
    if not result or result.returncode:
        return {}
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


def status(root, unit):
    return status_text(service_info(root, unit))


def status_text(props):
    if props.get("LoadState") == "not-found":
        return "не установлена"
    return {"active": "работает", "inactive": "остановлена", "failed": "ошибка запуска",
            "activating": "запускается", "deactivating": "останавливается"}.get(props.get("ActiveState"), "неизвестно")


def dns_ok(root, mode):
    error, _ = route.lookup(root, "127.1.1.1" if mode == "az" else "127.2.2.2", "localhost")
    return error in ("", "домен не найден", "нет IPv4 в ответе")


def unit_properties(root, unit, names):
    proc = command(root, "systemctl", "show", "--property=" + ",".join(names), unit)
    if not proc:
        raise Refused("Состояние службы недоступно.")
    fields = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    if fields.get("Id") != unit or (proc.returncode and fields.get("LoadState") != "not-found"):
        raise Refused("Состояние службы недоступно.")
    return fields


def properties(root, item):
    return unit_properties(root, SERVICES[item], PROPS)


def inspect(root, item):
    fields = properties(root, item)
    if fields.get("LoadState") != "loaded":
        raise Refused("Служба не загружена в systemd. Проверьте установку.")
    return fields


class ReloadRequired(Refused):
    """A single daemon-reload applies to all affected units."""


def check_reload(state):
    if state.get("NeedDaemonReload") == "yes":
        raise ReloadRequired(RELOAD_HINT)


def xray_timer_hint(root, state):
    # configure_boot() leaves direct startup disabled. The timer is read-only here.
    try:
        timer = unit_properties(root, SYNC_TIMER, ("Id", "LoadState", "ActiveState", "NeedDaemonReload", "Triggers"))
    except Refused:
        return f"Не удалось проверить таймер {SYNC_TIMER}. Откройте раздел «Общая диагностика»."
    check_reload(timer)
    if timer.get("LoadState") == "not-found":
        return f"Таймер {SYNC_TIMER} не найден. Проверьте установку VLESS."
    if (timer.get("LoadState") != "loaded"
            or "az-vless-sync.service" not in timer.get("Triggers", "").split()):
        return f"Проверьте настройки таймера {SYNC_TIMER}. Запуск Xray через него не подтверждён."
    if timer.get("ActiveState") != "active":
        return f"Таймер запуска Xray ({SYNC_TIMER}) не активен. Откройте раздел «Общая диагностика»."
    hint = f"Запуском управляет таймер {SYNC_TIMER}."
    if state.get("ActiveState") == "inactive":
        hint += (" Подождите 15 секунд и нажмите «Проверить ещё раз»."
                 " Если Xray не запустится, откройте раздел «Общая диагностика».")
    return hint


def idle_dependents(root, item, state):
    if state.get("Job") or state.get("BoundBy") or state.get("NConnections", "0") != "0":
        return False
    children = set(state.get("ConsistsOf", "").split())
    if children - ({"az-vless-dns.service"} if item == "vless" else set()):
        return False
    for service in state.get("RequiredBy", "").split():
        if item == "xray_dns" and service == SERVICES["vless"]:
            continue
        if (service not in ("az-vless-entry.service", "az-vless-xhttp.service")
                or status(root, service) not in ("остановлена", "не установлена")):
            return False
    return True


KNOT_OVERRIDE = "/etc/systemd/system/kresd@.service.d/override.conf"
KNOT_SETTINGS = (b"[Unit]\nBefore=antizapret.service\n\n[Service]\n"
                 b"LimitNPROC=infinity\nTasksMax=infinity\nLimitNOFILE=infinity")


def stock_override(root, item, state):
    from az_calls_assets import trusted_path
    paths = state.get("DropInPaths", "")
    if not paths:
        return True
    if item not in ("az", "vpn") or paths != KNOT_OVERRIDE:
        return False
    path = root / KNOT_OVERRIDE.lstrip("/")
    try:
        # Do not follow a symlink through an untrusted drop-in directory.
        for parent in path.parents:
            if parent == root:
                break
            trusted_path(parent, directory=True)
        trusted_path(path)
        if path.stat().st_size > len(KNOT_SETTINGS) + 1:
            return False
        raw = path.read_bytes()
    except (OSError, ValueError):
        return False
    if raw not in (KNOT_SETTINGS, KNOT_SETTINGS + b"\n"):
        return False
    state["override_sha256"] = hashlib.sha256(raw).hexdigest()
    return True


def stable(root, item):
    from az_calls_assets import trusted_path
    if os.path.lexists(root / PENDING):
        raise Refused(RECOVER)
    unit = SERVICES[item]
    state = inspect(root, item)
    check_reload(state)
    if item == "vless" and state.get("UnitFileState") == "disabled":
        raise Refused(xray_timer_hint(root, state))
    if state.get("UnitFileState") != ("static" if item == "xray_dns" else "enabled"):
        raise Refused("Проверьте режим автозапуска службы.")
    if (state.get("ActiveState") != "inactive" or state.get("SubState") != "dead"
            or state.get("NeedDaemonReload") != "no"
            or state.get("CanStart") != "yes" or state.get("CanStop") != "yes"
            or not stock_override(root, item, state) or state.get("TriggeredBy") or not idle_dependents(root, item, state)):
        raise Refused("Нужна остановленная служба без сторонних переопределений, активных зависимостей и ожидающих задач.")
    expected = ["/etc/systemd/system/" + unit]
    if item in ("az", "vpn"):
        expected = [p + "/systemd/system/kresd@.service" for p in ("/usr/lib", "/lib")]
        # A stock Knot template alone does not identify a resolver used by AntiZapret.
        setup = root / "root/antizapret/setup"
        if (not setup.is_file() or setup.is_symlink()
                or not route.local_dns(item, route.settings(root))):
            raise Refused("Этот локальный DNS не настроен в AntiZapret.")
        if dns_ok(root, item):
            raise Refused("Резолвер уже отвечает. Запуск второго экземпляра не требуется.")
    if state.get("FragmentPath") not in expected:
        raise Refused("Нестандартная служба. Требуется ручная проверка.")
    path = root / state["FragmentPath"].lstrip("/")
    try:
        trusted_path(path)
        if path.stat().st_size > 65536:
            raise ValueError
        content = path.read_bytes()
    except (OSError, ValueError):
        raise Refused("Не удалось проверить файл службы.") from None
    digest = hashlib.sha256(content).hexdigest()
    if item in TEMPLATES and digest != TEMPLATES[item]:
        raise Refused("Файл службы отличается от штатного. Автоматический запуск недоступен.")
    if item == "vless":
        # Starting Xray must not bring up a network namespace or rebuild routes.
        if ((root / "etc/antizapret-vless/pending.json").exists()
                or status(root, "az-vless-net.service") != "работает"):
            raise Refused("Сначала проверьте сеть и DNS VLESS в общей диагностике.")
        # Stopping Xray on rollback also stops its private resolver. Never
        # include a resolver which was serving anything before this operation.
        state["private_dns"] = stable(root, "xray_dns")
        server = root / "etc/antizapret-vless/server.json"
        if server.is_symlink() or not server.is_file() or server.stat().st_size > 32 << 20:
            raise Refused("Недоступен конфиг Xray.")
        state["config"] = hashlib.sha256(server.read_bytes()).hexdigest()
    return dict(state, sha256=digest)


def completion(root, requested=None):
    """Only acknowledge a proven outcome. Never retry a start or stop after a crash."""
    from az_calls_assets import trusted_path
    from az_diagnosis_operations import blocked
    if blocked(root):
        raise Refused("Сначала завершите другие операции в разделе «Операции и восстановление».")
    try:
        trusted_path(root / STORE, True)
        records, stamps = [], []
        for rel in (BACKUP, PENDING):
            path = root / rel
            trusted_path(path)
            st = path.lstat()
            if (path.resolve() != path.absolute() or st.st_size > 8192 or st.st_nlink != 1
                    or st.st_mode & 0o077):
                raise ValueError
            records.append(json.loads(path.read_bytes()))
            stamps.append((st.st_ino, st.st_mtime_ns))
        before, pending = records
        if not isinstance(before, dict) or not isinstance(pending, dict):
            raise ValueError
        instances = pending.pop("instances", None)
        item = next(k for k, unit in UNITS.items() if unit == before.get("unit"))
        members = [item, "xray_dns"] if item == "vless" else [item]
        if (requested is not None and item != requested or before != pending
                or set(before) != {"unit", "state", "substate", "enabled", "inactive", "digest", "timestamp"}
                or before["state"] != "inactive" or before["substate"] != "dead" or before["enabled"] is not True
                or before["inactive"] != [SERVICES[k] for k in members] or type(before["timestamp"]) is not int
                or not re.fullmatch("[a-f0-9]{64}", before["digest"])):
            raise ValueError
        if instances is not None and (not isinstance(instances, dict) or set(instances) != set(members)
                                      or not all(re.fullmatch("[0-9a-f]{32}", v) and v != "0"*32
                                                 for v in instances.values())):
            raise ValueError
        states = {key: inspect(root, key) for key in members}
        for key, state in states.items():
            check_reload(state)
            if (state.get("Job") or state.get("NeedDaemonReload") != "no"
                    or state.get("UnitFileState") != ("static" if key == "xray_dns" else "enabled")
                    or not stock_override(root, key, state)):
                raise ValueError
        if all(s.get("ActiveState") == "inactive" and s.get("SubState") == "dead"
               and not s.get("InvocationID") and s.get("MainPID", "0") == "0" for s in states.values()):
            outcome = "Подтверждён возврат к исходному состоянию. Служба остановлена."
        elif instances and all(s.get("InvocationID") == instances[k] and healthy(root, k, s)
                               for k, s in states.items()):
            outcome = "Работает именно запущенный Доктором экземпляр. Проверка прошла."
        else:
            raise ValueError
    except (OSError, ValueError, TypeError, KeyError, StopIteration, RecursionError, subprocess.SubprocessError):
        raise Refused(RECOVER) from None
    stamp = json.dumps(["complete", before, instances, stamps, states], sort_keys=True)
    return dict(fix=item, finish=True, digest=hashlib.sha256(stamp.encode()).hexdigest(),
                text=f"Завершить проверку · {TITLES[item]}\n{outcome}\n"
                "После повторной сверки закроется только запись о незавершённой операции Доктора. "
                "Исходная копия сохранится. Службы останутся в текущем состоянии.")


def services(root):
    """Read-only server inventory. A failed check must not hide the other services."""
    from az_diagnosis_operations import blocked
    in_progress = blocked(root)
    pending = os.path.lexists(root / PENDING)
    reload_needed = False
    lines, options = [], []
    for item, title in TITLES.items():
        summary = ""
        try:
            state = properties(root, item)
            summary = status_text(state)
            if state.get("LoadState") not in ("loaded", "not-found"):
                summary = "не загружена в systemd"
            elif state.get("LoadState") == "loaded":
                if state.get("ActiveState") == "active":
                    if not healthy(root, item, state):
                        summary = "запущена, проверка не пройдена"
                    elif item == "vless":
                        dns = inspect(root, "xray_dns")
                        if not healthy(root, "xray_dns", dns):
                            summary = "запущена, проверьте локальный DNS Xray"
                        check_reload(dns)
                check_reload(state)
                if state.get("ActiveState") == "inactive" and not pending:
                    stable(root, item)
                    options.append(dict(fix=item, title=title))
                elif item == "vless" and state.get("UnitFileState") == "disabled" and not pending:
                    summary += ". " + xray_timer_hint(root, state)
        except ReloadRequired:
            summary += " · настройки изменились"
            reload_needed = True
        except Refused as exc:
            summary = (summary + ". " if summary else "") + str(exc)
        except (OSError, subprocess.SubprocessError):
            summary = "не удалось проверить состояние"
        lines.append(f"{title} · {summary}")
    if pending:
        try:
            proposal = completion(root)
            lines.append("\nПроверьте итог прерванного запуска. Повторный запуск заблокирован.")
            options.append(dict(fix=proposal["fix"], title=TITLES[proposal["fix"]], finish=True))
        except Refused as exc:
            lines.append("\n" + str(exc))
    elif in_progress:
        options.clear()
        lines.append("\nСначала проверьте раздел «Операции и восстановление».")
    elif reload_needed:
        lines.append("\n" + RELOAD_HINT)
    if options and not pending:
        lines.append("\nЗапуск общей службы затронет всех, кто ей пользуется.")
    elif not pending and not reload_needed and not in_progress:
        lines.append("\nНет служб, которые можно безопасно запустить.")
    return dict(text="\n".join(lines), options=options)


def preview(root, item):
    if not isinstance(item, str) or item not in UNITS:
        raise Refused(STALE)
    if os.path.lexists(root / PENDING):
        return completion(root, item)
    from az_diagnosis_operations import blocked
    if blocked(root):
        raise Refused("Сначала проверьте «Операции и восстановление».")
    state = stable(root, item)
    unit = UNITS[item]
    stamp = json.dumps(["start", unit, state], sort_keys=True)
    dependency = ["Вместе с Xray запустится его остановленный локальный DNS. Откат вернёт обе службы."] if item == "vless" else []
    text = "\n".join(["Службы сервера · " + TITLES[item],
                      f"Запустить {unit} · сейчас остановлена, автозапуск включён.",
                      *dependency,
                      "Служба общая для сервера. После запуска она снова сможет принимать запросы.",
                      "Сохраним исходное состояние, запустим службу и повторим проверку. "
                      "При ошибке остановим только запущенный экземпляр.",
                      "Права, настройки, ключи и маршруты не изменятся. План действует 2 минуты."])
    return dict(text=text, digest=hashlib.sha256(stamp.encode()).hexdigest())


@contextmanager
def locked(root):
    from az_calls_assets import trusted_path
    base = root / STORE
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    trusted_path(base, True)
    path = root / "run/az-hub-components.lock"
    with os.fdopen(os.open(path, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o600), "rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Refused("Сейчас изменяются компоненты. Повторите диагностику позже.") from None
        yield


def control(root, item, verb):
    if root != Path("/") or verb not in ("start", "stop", "reset-failed"):
        raise Refused(STALE)
    subprocess.run(["systemctl", "--job-mode=fail", verb, SERVICES[item]], timeout=20,
                   check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def healthy(root, item, state):
    if state.get("ActiveState") != "active":
        return False
    if item in ("page", "feed"):
        path = "/run/az-hub-page.sock" if item == "page" else "127.0.0.1:18089"
        return state.get("SubState") == "listening" and path in state.get("Listen", "")
    if state.get("SubState") != "running" or state.get("MainPID", "0") == "0":
        return False
    return item in ("vless", "xray_dns") or dns_ok(root, item)


def can_stop(root, item, invocation):
    state = inspect(root, item)
    if state.get("Job") or (state.get("InvocationID") and invocation and state["InvocationID"] != invocation):
        raise Refused(RECOVER)
    if state["ActiveState"] not in ("inactive", "failed"):
        if not invocation or invocation != state.get("InvocationID") or not idle_dependents(root, item, state):
            raise Refused(RECOVER)
    return state["ActiveState"]


def rollback(root, item, invocation):
    state = can_stop(root, item, invocation)
    if state not in ("inactive", "failed"):
        control(root, item, "stop")
    if state == "failed":
        control(root, item, "reset-failed")
    restored = inspect(root, item)
    if restored.get("ActiveState") != "inactive" or restored.get("SubState") != "dead" or restored.get("Job"):
        raise Refused(RECOVER)


def apply(root, item, digest, authorize):
    from az_calls import write
    with locked(root):
        authorize()
        proposal = preview(root, item)
        if proposal["digest"] != digest:
            raise Refused(STALE)
        if proposal.get("finish"):
            authorize()
            if completion(root, item)["digest"] != digest:
                raise Refused(STALE)
            authorize()
            write(root, PENDING, None)
            return dict(text="Проверка завершена. Рабочие службы, настройки и исходная копия сохранены.")
        unit = UNITS[item]
        members = [item, "xray_dns"] if item == "vless" else [item]
        before = dict(unit=unit, state="inactive", substate="dead", enabled=True,
                      inactive=[SERVICES[k] for k in members],
                      digest=digest, timestamp=int(time.time()))
        write(root, BACKUP, before)
        authorize()
        if preview(root, item)["digest"] != digest:
            raise Refused(STALE)
        write(root, PENDING, before)
        started = {}
        try:
            authorize()
            control(root, item, "start")
            for key in members:
                invocation = inspect(root, key).get("InvocationID", "")
                if not re.fullmatch("[0-9a-f]{32}", invocation) or invocation == "0" * 32:
                    raise Refused(STALE)
                started[key] = invocation
            write(root, PENDING, dict(before, instances=started))
            for _ in range(5):
                time.sleep(.25)
                states = {key: inspect(root, key) for key in members}
                if any(states[k].get("InvocationID") != started[k] for k in members):
                    raise Refused(STALE)
                if all(healthy(root, k, states[k]) for k in members):
                    break
            else:
                raise Refused(STALE)
            authorize()
            write(root, PENDING, None)
        except (Exception, KeyboardInterrupt):
            try:
                for key in members:
                    can_stop(root, key, started.get(key))
                for key in members:
                    rollback(root, key, started.get(key))
                write(root, PENDING, None)
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                raise Refused(RECOVER) from None
            raise Refused(f"Ошибка при исправлении. Откат подтверждён, {unit} снова остановлена.") from None
    test = "DNS отвечает" if item in ("az", "vpn") else "сокет слушает" if item in ("page", "feed") else "процесс Xray запущен"
    return dict(text=f"{unit} · {test}. Повторная проверка службы прошла.")
