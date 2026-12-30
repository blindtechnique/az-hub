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

import az_diagnosis as doctor
from az_diagnosis_route import Refused, command

STORE = Path("var/lib/az-hub/components")
BACKUP = STORE / "doctor-before.json"
PENDING = STORE / "doctor-pending.json"
STALE = "Состояние изменилось. Повторите диагностику и откройте новый план."
RECOVER = "Откат не подтверждён. Сверьте состояние службы с /var/lib/az-hub/components/doctor-pending.json."
# Only the exact installed templates from page_setup and units. Do not start
# a unit just because it has the right name or listens on the expected port.
TEMPLATES = {
    "page": "781db0ceb35f9da6ad27369575ce7f803df833c810710a738df12cfb115a35bf",
    "feed": "80816ec19f2a1ca3d8dd2e1cc5e9a7b4d7ce9927d391474369f0910033563cfd",
    "vless": "749ce7ea27d76f45d933a604a62db74e34d66f246c66bfa2836e98580a33d62b",
    "xray_dns": "009c11a8fbfbe5c4360fa9b369e640d25339d4472d6edf0d32a5d771747455d7",
}
# The private DNS unit is static, PartOf Xray and never an IPC operation.
SERVICES = dict(doctor.UNITS, xray_dns="az-vless-dns.service")
PROPS = ("Id", "LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath", "DropInPaths",
         "InvocationID", "StateChangeTimestampMonotonic", "NeedDaemonReload", "CanStart", "CanStop", "Job",
         "MainPID", "NConnections", "TriggeredBy", "Listen", "PartOf", "BoundBy", "ConsistsOf", "RequiredBy")


def dns_ok(root, mode):
    from az_diagnosis_route import lookup
    error, _ = lookup(root, "127.1.1.1" if mode == "az" else "127.2.2.2", "localhost")
    return error in ("", "домен не найден", "нет IPv4 в ответе")


def inspect(root, item):
    unit = SERVICES[item]
    proc = command(root, "systemctl", "show", "--property=" + ",".join(PROPS), unit)
    if not proc or proc.returncode:
        raise Refused("Состояние службы недоступно.")
    fields = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    if fields.get("Id") != unit or fields.get("LoadState") != "loaded":
        raise Refused("Служба не загружена в systemd. Проверьте установку.")
    return fields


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
                or doctor.status(root, service) not in ("остановлена", "не установлена")):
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
    if (state.get("ActiveState") != "inactive" or state.get("SubState") != "dead"
            or state.get("UnitFileState") != ("static" if item == "xray_dns" else "enabled")
            or state.get("NeedDaemonReload") != "no"
            or state.get("CanStart") != "yes" or state.get("CanStop") != "yes"
            or not stock_override(root, item, state) or state.get("TriggeredBy") or not idle_dependents(root, item, state)):
        raise Refused("Нужна остановленная служба с включённым автозапуском, без сторонних переопределений и ожидающих задач.")
    expected = ["/etc/systemd/system/" + unit]
    if item in ("az", "vpn"):
        expected = [p + "/systemd/system/kresd@.service" for p in ("/usr/lib", "/lib")]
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
                or doctor.status(root, "az-vless-net.service") != "работает"):
            raise Refused("Сначала проверьте сеть и DNS VLESS в общей диагностике.")
        # Stopping Xray on rollback also stops its private resolver. Never
        # include a resolver which was serving anything before this operation.
        state["private_dns"] = stable(root, "xray_dns")
        server = root / "etc/antizapret-vless/server.json"
        if server.is_symlink() or not server.is_file() or server.stat().st_size > 32 << 20:
            raise Refused("Недоступен конфиг Xray.")
        state["config"] = hashlib.sha256(server.read_bytes()).hexdigest()
    return dict(state, sha256=digest)


def preview(root, data):
    card, row = doctor.selected(root, data)
    item, mode = data["fix"], data["mode"]
    if (item not in doctor.applicable(root, card, row, data)
            or doctor.access_problem(card, row, mode)):
        raise Refused(STALE)
    state = stable(root, item)
    unit = doctor.UNITS[item]
    fields = {k: data[k] for k in (*doctor.FIELDS, "fix")}
    stamp = json.dumps([fields, card["client_id"], card["revision"], row["ref"], state], sort_keys=True)
    dependency = ["Вместе с Xray запустится его остановленный локальный DNS. Откат вернёт обе службы."] if item == "vless" else []
    text = "\n".join([card["name"][:100] + " · " + doctor.label(row, mode),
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


def apply(root, data, digest, authorize):
    from az_calls import write
    item = data["fix"]
    with locked(root):
        authorize()
        if preview(root, data)["digest"] != digest:
            raise Refused(STALE)
        unit = doctor.UNITS[item]
        members = [item, "xray_dns"] if item == "vless" else [item]
        before = dict(unit=unit, state="inactive", substate="dead", enabled=True,
                      inactive=[SERVICES[k] for k in members],
                      digest=digest, timestamp=int(time.time()))
        write(root, BACKUP, before)
        authorize()
        if preview(root, data)["digest"] != digest:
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
    return dict(text=f"{unit} · {test}. Повторная проверка службы прошла. Проверьте подключение на устройстве.")
