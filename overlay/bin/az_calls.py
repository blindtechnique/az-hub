"""Shared WhatsApp switch. Keep all operator decisions outside the service adapters."""
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path.insert(0, str(HERE))

import az_calls_linux as linux
import az_calls_delivery as delivery
from az_calls_assets import PACK, stage, trusted_path, verify
from az_calls_linux import Refused, need, UNITS

TITLE = "Звонки WhatsApp"
DATA = Path("var/lib/az-hub/components")
STATE = DATA / "whatsapp.json"
PENDING = DATA / "whatsapp-pending.json"
PENDING_LIMIT = 512 * 1024  # Bounded expiry receipts across four /24 AWG pools.
SYSTEM = Path("etc/systemd/system")
STALE = "Состав служб, конфиги или DCO изменились. Откройте план заново."
FOREIGN = "Обнаружена внешняя установка или изменённый файл. AZ Hub не заменит его."
RECOVER = "Не завершён откат звонков. Проверьте службы и выполните python3 -IB /opt/antizapret-awg/az_calls.py --recover."
ERROR = "Не удалось проверить службы звонков. Проверьте состояние в CLI."
TIMER = "az-hub-whatsapp-recover"
PREPARED = "Пакет проверен и установлен. Службы и DCO не менялись."
BUTTONS = {"prepare": "Скачать пакет", "on": "Включить", "off": "Отключить"}


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read(root, rel):
    path = root / rel
    if not os.path.lexists(path):
        return None
    trusted_path(path.parent, True)
    trusted_path(path)
    need(path.stat().st_size <= (PENDING_LIMIT if rel == PENDING else 65536), FOREIGN)
    value = json.loads(path.read_bytes())
    need(type(value) is dict and value.get("version") == 1, FOREIGN)
    return value


def write(root, rel, data):
    path = root / rel
    if data is None:
        path.unlink(missing_ok=True)
    else:
        body = json.dumps(data, sort_keys=True).encode()
        need(len(body) <= (PENDING_LIMIT if rel == PENDING else 65536), FOREIGN)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            out.write(body)
            out.flush()
            os.fsync(out.fileno())
        Path(out.name).replace(path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def own_files(root, spec, enabled, *, partial=False):
    base = root / SYSTEM
    trusted_path(base, True)
    files = linux.service_files(spec)
    for name, body in files.items():
        path = base / name
        if os.path.lexists(path.parent):
            trusted_path(path.parent, True)
        if os.path.lexists(path):
            need(enabled or partial, FOREIGN)
            trusted_path(path)
            need(path.stat().st_size <= 32768 and path.read_bytes() == body.encode(), FOREIGN)
        else:
            need(not enabled or partial, FOREIGN)
    return files


def reconcile(root, spec, enable):
    files = own_files(root, spec, not enable, partial=True)
    for name, body in files.items():
        path = root / SYSTEM / name
        if enable:
            if not os.path.lexists(path):
                path.parent.mkdir(mode=0o755, exist_ok=True)
                trusted_path(path.parent, True)
                with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
                    tmp.write(body.encode())
                    tmp.flush()
                    os.fchmod(tmp.fileno(), 0o644)
                    os.fsync(tmp.fileno())
                    os.link(tmp.name, path)
        elif os.path.lexists(path):
            trusted_path(path)
            need(path.read_bytes() == body.encode(), FOREIGN)
            path.unlink()
    own_files(root, spec, enable)


def warnings(spec, enabling, *, keep_dco=False, keep_core=False):
    kinds = {UNITS[d][0] for d in spec["devices"]}
    lines = ["Возможны разрыв связи и повторное подключение. Выберите время с минимальной нагрузкой.",
             "Конфиги, ключи, ссылки, маршруты клиентов и режимы DCO сохраняются."]
    if enabling:
        lines.append("Обработка только для разрешённых ретрансляторов IPv4 UDP/3478 внутри туннеля. "
                     "Прямой трафик телефона сервер не видит. Звонки не гарантированы.")
        if kinds & {"wg", "awg", "vless"}:
            lines.append("Будут использованы специальные серверные сборки. Возможны рост нагрузки на CPU "
                         "и снижение скорости, особенно при переходе из ядра в пользовательский режим.")
    else:
        lines.append("Возврат штатной обработки. Проблема со звуком или соединением может вернуться.")
    if keep_core:
        lines.append("Выбранная сборка Xray уже работает. Перезапуск VLESS не требуется.")
    elif "vless" in kinds:
        lines.append("Перезапуск общего Xray затронет все включённые транспорты VLESS.")
    if keep_dco:
        lines.append("Штатный DCO уже работает. Уберём только настройки звонков без перезапуска OpenVPN.")
    elif "ovpn" in kinds:
        lines.append("OpenVPN перезапустится. Ускорение DCO сохранится. " +
                     ("Вместо штатного модуля будет загружен проверенный внешний ovpn без подписи Secure Boot. "
                      "Ядро отметит загрузку стороннего модуля. После смены ядра потребуется совместимая сборка. "
                      "Проверка подписей не отключается."
                      if enabling else "Будет возвращён штатный модуль ovpn."))
    lines.append("При ошибке AZ Hub попытается автоматически вернуть прежнее состояние.")
    return lines


def package_plan(root):
    need(os.uname().machine == "x86_64", "Пакет звонков доступен только для Linux x86-64.")
    need(not os.path.lexists(root / STATE), "Сначала отключите обработку звонков.")
    need(not os.path.lexists(root / PENDING), RECOVER)
    try:
        missing = delivery.inventory(root)
    except (ValueError, OSError):
        raise Refused(FOREIGN) from None
    need(missing, "Пакет уже установлен. Обновите статус.")
    changes = []
    if "v1" in missing:
        changes.append("серверные сборки и модули DCO для /22")
    else:
        if any(name in ("wg", "wg-vpn", "amneziawg-go") for name in missing):
            changes.append("обновлённые обработчики WG и AWG")
        elif any(name in ("wg.py", "wg-vpn.py") for name in missing):
            changes.append("обновлённые обработчики WG")
        if "xray" in missing or "xray_start.py" in missing:
            changes.append("обработчик VLESS для Vision, XHTTP REALITY и XHTTP TLS")
    if "udp21" in missing:
        changes.append("модули DCO для UDP /21")
    text = (f"Скачать с GitHub пакет {delivery.TAG} для Linux x86-64 "
            f"({delivery.SIZE / 1048576:.1f} МиБ)?\n"
            "Будут установлены " + ", ".join(changes) + ".\n"
            "AZ Hub проверит подпись, перечень компонентов и SHA-256 архива и каждого файла. Службы, DCO и конфиги не изменятся. "
            "Для включения потребуется отдельное подтверждение.")
    stamp = digest(["prepare", delivery.URL, delivery.SIZE, delivery.SHA256, missing])
    return dict(text=text, mode="prepare", digest=stamp, spec={"module": ""})


def plan(root, mode=""):
    need(mode == "" or mode in BUTTONS)
    if mode == "prepare":
        return package_plan(root)
    need(not os.path.lexists(root / PENDING), RECOVER)
    saved = read(root, STATE)
    owned = saved["devices"] if saved else []
    if saved:
        own_files(root, saved, True)
    snapshot = linux.inspect(root, owned)
    services = snapshot["services"]
    ready = sorted(d for d, info in services.items() if not info["reason"])
    if saved:
        selected = sorted(owned)
        spec = saved
    else:
        selected = ready if snapshot["nets"] and snapshot["pack"] == "готов" else []
        module = snapshot["module"] if any(UNITS[d][0] == "ovpn" for d in selected) else ""
        spec = dict(version=1, devices=selected, nets=snapshot["nets"], module=module)
        if any(UNITS[d][0] == "wg" for d in selected):
            spec["wait_wg"] = True
        if module in linux.UDP21_HASHES:
            spec["udp21"] = [d for d in selected if d.endswith("-udp") and services[d].get("prefix") == 21]
        if selected:
            own_files(root, spec, False)
    keep = (linux.retained_driver(spec, services) if saved and spec["module"]
            and all(d in services and services[d].get("dco") for d in selected if UNITS[d][0] == "ovpn") else "")
    stock, notes = linux.builds(snapshot.get("kernel"))
    blocked = ""
    if snapshot["busy"]:
        blocked = "Дождитесь окончания обновления AntiZapret или AZ Hub."
    elif saved and any(d not in services or "pid" not in services[d] or services[d].get("unsafe") for d in selected):
        blocked = "Сначала проверьте остановленные службы и изменённые параметры."
    elif (saved and spec["module"] and
          snapshot["live_dco"] != sorted(d for d in selected if UNITS[d][0] == "ovpn")):
        blocked = "Состав интерфейсов DCO изменился. Автоматическая замена запрещена."
    elif (saved and spec["module"] and (not stock or snapshot["driver"] not in (stock, notes.get(spec["module"])))
          and not (keep and keep == snapshot["driver"])):
        blocked = "Загружен другой драйвер. Автоматическая замена запрещена."
    elif not saved and snapshot["pack"] != "готов":
        need(not mode, STALE)
        data = package_plan(root)
        data["text"] = ("Установлена предыдущая версия. Обновите пакет звонков перед включением."
                        if snapshot["pack"] == "устарел" else
                        "Выключено в AZ Hub. Для проверки совместимости нужен пакет звонков. "
                        "Загрузить его можно здесь. Включение подтверждается отдельно.")
        return data
    elif not saved and not snapshot["nets"]:
        blocked = "Не удалось подтвердить разрешённые сети ретрансляторов AntiZapret."
    elif not selected:
        blocked = "Нет совместимых работающих служб."
    next_mode = "" if blocked else ("off" if saved else "on")
    need(not mode or mode == next_mode, blocked or STALE)
    effective = saved and not blocked and all(d in ready for d in owned)
    if saved and (saved["nets"] != snapshot["nets"] or snapshot["pack"] != "готов"):
        effective = False
    state = ("Включено" if effective else "Нужна проверка") if saved else "Выключено в AZ Hub"
    lines = [state if not mode else ("Включить обработку звонков?" if mode == "on" else "Отключить обработку звонков?")]
    if not saved and len(ready) != len(services) and selected:
        lines.append("Частичная поддержка. Остальные подключения не изменятся.")
    if saved and saved["nets"] != snapshot["nets"]:
        lines.append("Список сетей изменился. Нужна повторная проверка совместимости.")
    if saved and snapshot["pack"] != "готов":
        lines.append("Установлен предыдущий пакет. Для обновления отключите компонент в окно обслуживания."
                     if snapshot["pack"] == "устарел" else "Проверьте целостность пакета звонков.")
    for dev, item in services.items():
        dco = " · DCO вкл" if item.get("dco") else ""
        if dev.endswith("-udp") and item.get("prefix") == 21:
            dco = " /21" + dco
        if item["reason"]:
            why = item["reason"]
            if mode == "off" and dev in selected:
                why += " · убрать настройки AZ Hub"
        elif dev not in selected:
            why = "без изменений"
        elif not mode:
            why = "подключено" if saved else "доступно"
        else:
            why = "включить" if mode == "on" else "вернуть штатную обработку"
        if mode and dev in selected:
            count = item.get("clients")
            why += " · активность неизвестна" if count is None else f" · активных ≈ {count}"
        transports = item.get("transports", [])
        if saved and dev == "vless" and dev in selected and snapshot["pack"] != "готов":
            transports = []
            if not mode and not item["reason"]:
                why = "обновите пакет для поддержки всех транспортов"
        lines.append(f"{linux.label(dev, transports)}{dco} — {why}")
    if blocked:
        lines.append(blocked)
    elif mode:
        lines.extend(["", *warnings(spec, mode == "on", keep_dco=bool(keep),
                                    keep_core=services.get("vless", {}).get("retain_core", False))])
    if mode == "on" and not saved:
        import az_approval
        missing = az_approval.missing(root)
        lines.append("")
        if missing is None:
            lines.append("Не удалось проверить подтверждение по SSH. Проверьте az-hub --approval status.")
        elif "components" in missing:
            lines.extend(["🔐 Подтверждение компонентов по SSH выключено.",
                          "Чтобы дополнительно проверять действия из Telegram, выполните по SSH",
                          "az-hub --approval components:on",
                          "Затем откройте план заново. Остальные настройки сохранятся."])
        else:
            lines.append("🔐 Для изменения компонентов из Telegram нужно разовое подтверждение по SSH.")
    stamp = digest([mode, spec, snapshot])
    addon = not (saved or mode or snapshot["busy"]) and snapshot.get("needs_udp21", False)
    return dict(text="\n".join(lines), mode=next_mode, digest=stamp, spec=spec, before=services, addon=addon, keep_dco=bool(keep))


def preview(root, mode):
    try:
        data = plan(root, mode)
        return dict(text=data["text"], mode=data["mode"], digest=data["digest"],
                    addon=data.get("addon", False), driver=bool(data["spec"]["module"]) and not data.get("keep_dco", False))
    except Refused:
        raise
    except linux.PROBE_ERRORS:
        raise Refused(ERROR) from None


def transition(root, spec, before, enable, *, restoring=False):
    own_files(root, spec, not enable, partial=restoring)
    groups = {k: [d for d in spec["devices"] if UNITS[d][0] == k] for k in ("wg", "awg", "ovpn", "vless")}
    keep = linux.retained_driver(spec, before)
    if keep:
        need(linux.driver() == keep and linux.native_dco(keep), STALE)
        groups["ovpn"] = []
    if groups["vless"] and before["vless"].get("retain_core"):
        groups["vless"] = []
    if enable:
        verify(root / PACK, allow_previous=restoring)
    # Stop with the previous ExecStop definition, including awg-quick's teardown.
    for dev in groups["wg"]:
        if linux.properties(linux.wg_unit(dev)).get("ActiveState") in ("active", "activating"):
            linux.unit("stop", linux.wg_unit(dev))
    for dev in groups["ovpn"] + groups["awg"]:
        linux.unit("stop", UNITS[dev][1])
    if spec["module"]:
        if linux.properties(linux.LOADER).get("ActiveState") == "active":
            linux.unit("stop", linux.LOADER)
        if not keep:
            linux.switch_driver(spec["module"], enable)
    reconcile(root, spec, enable)
    linux.run("systemctl", "daemon-reload")
    for dev in groups["ovpn"] + groups["awg"] + groups["vless"]:
        linux.unit("restart" if dev == "vless" else "start", UNITS[dev][1])
    if enable:
        for dev in groups["wg"]:
            linux.unit("start", linux.wg_unit(dev))
    if groups["vless"]:
        linux.unit("start", "az-vless-sync.service")
    deadline = time.monotonic() + 14
    pending_mtu = list(groups["awg"])
    while True:
        try:
            while pending_mtu:
                dev = pending_mtu[0]
                linux.restore_mtu(dev, before[dev], enable)
                pending_mtu.pop(0)
            linux.check_after(spec, before, enable)
            break
        except linux.PROBE_ERRORS:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.65)


def restore(root):
    pending = read(root, PENDING)
    if pending:
        original = pending["prior"]
        try:
            transition(root, pending["spec"], pending["before"], original is not None, restoring=True)
        except Exception:
            # One failed recovery step must not leave the other previously running tunnels down.
            # Do not retry a stop, replace an unknown module or overwrite an edited unit here.
            for dev in pending["spec"]["devices"]:
                if dev in UNITS and dev in pending["before"] and UNITS[dev][0] != "wg":
                    try:
                        linux.unit("start", UNITS[dev][1])
                        if UNITS[dev][0] == "awg":
                            linux.restore_mtu(dev, pending["before"][dev], original is not None)
                    except linux.PROBE_ERRORS:
                        continue  # Keep the journal until every postcondition is verified.
            raise
        write(root, STATE, original)
        write(root, PENDING, None)


def arm(root, driver):
    need(root == Path("/"))
    linux.run("systemd-run", "--quiet", "--collect", "--on-active=260s", "--unit=" + TIMER,
              "--timer-property=RemainAfterElapse=no", "--timer-property=AccuracySec=1s", "--property=Type=oneshot",
              "--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict", "--property=PrivateTmp=yes",
              "--property=ReadWritePaths=/etc/systemd/system /var/lib/az-hub/components",
              "--property=CapabilityBoundingSet=CAP_NET_ADMIN" + (" CAP_SYS_MODULE" if driver else ""),
              "--property=LimitCORE=0", "--property=TimeoutStartSec=240s",
              "/usr/bin/python3", "-IB", linux.PROGRAM, "--recover")
    need(linux.properties(TIMER + ".timer").get("ActiveState") == "active")


def disarm(root):
    if not os.path.lexists(root / PENDING):
        try:
            linux.unit("stop", TIMER + ".timer")
        except linux.PROBE_ERRORS:
            pass  # Timer sees no pending journal and exits without changes.


@contextmanager
def locked(root):
    directory = root / DATA
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    trusted_path(directory, True)
    fd = os.open(directory / "whatsapp.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with ExitStack() as locks:
        locks.enter_context(os.fdopen(fd, "r+"))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            shared = root / "run/az-hub-components.lock"
            shared.parent.mkdir(exist_ok=True)
            descriptor = os.open(shared, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            locks.callback(os.close, descriptor)
            fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
            # Both jobs reserve their own lock first. Check the other's lock
            # read-only, even before the transaction journal has been written.
            try:
                guard = os.open(root / "run/az-hub-backup.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except FileNotFoundError:
                guard = None
            if guard is not None:
                locks.callback(os.close, guard)
                try:
                    fcntl.flock(guard, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise Refused("Дождитесь завершения резервного копирования или восстановления.") from None
        except OSError:
            raise Refused("Уже выполняется изменение компонентов.") from None
        yield


def prepare(root, stamp, authorize):
    try:
        with delivery.fetched() as source:
            need(package_plan(root)["digest"] == stamp, STALE)
            authorize()
            stage(root, source)
    except (Refused, PermissionError):
        raise
    except ValueError:
        raise Refused("Проверка пакета не пройдена. Включение отменено.") from None
    except linux.PROBE_ERRORS:
        raise Refused("Не удалось установить пакет. Проверьте доступ к GitHub и свободное место. "
                      "Службы и DCO не менялись.") from None
    return dict(text=PREPARED)


def apply(root, mode, stamp, authorize):
    need(mode in BUTTONS, STALE)
    with locked(root):
        data = plan(root, mode)
        need(secrets.compare_digest(stamp, data["digest"]), STALE)
        if mode == "prepare":
            authorize()
            return prepare(root, stamp, authorize)
        spec = data["spec"]
        original = read(root, STATE)
        authorize()
        if (root / SYSTEM / "awg-stats.service").is_file():
            # Flush per-session counters before replacing interfaces.
            linux.sample_stats()
            need(plan(root, mode)["digest"] == stamp, STALE)
        linux.expiry_proofs(root, data["before"])
        arm(root, bool(spec["module"]) and not data["keep_dco"])
        try:
            authorize()
            write(root, PENDING, dict(version=1, spec=spec, prior=original, before=data["before"]))
            transition(root, spec, data["before"], mode == "on")
            write(root, STATE, spec if mode == "on" else None)
            write(root, PENDING, None)
        except BaseException:
            try:
                restore(root)
            except Exception:
                raise Refused(RECOVER) from None
            raise Refused("Переключение отменено. Прежнее состояние восстановлено.") from None
        finally:
            disarm(root)
    return dict(text="Обработка звонков включена для выбранных служб." if mode == "on"
                else "Обработка звонков отключена. Штатные службы восстановлены.")


def console(root, *, first=False, notice=""):
    import az_audit
    import az_console as ui
    data = preview(root, "")
    if first and (data["mode"] == "off" or os.path.lexists(root / STATE)):
        return
    if first:
        text = ("Может помочь, если после ответа звонок зависает или нет звука. "
                "Работает только для трафика внутри VPN. Позже доступно в «Компонентах».\n\n" + data["text"])
    else:
        text = data["text"]
    if notice:
        text = notice + "\n\n" + text
    modes = [data["mode"]] if data["mode"] else []
    if data["addon"]:
        modes.insert(0, "prepare")
    options = [BUTTONS[m] if not first or m != "on" else "Посмотреть условия" for m in modes]
    if data["addon"]:
        options[0] = "Скачать пакет для UDP /21"
    import az_approval
    can_protect = ("on" in modes and "components" in (az_approval.missing(root) or []))
    if can_protect:
        options.append("Включить подтверждение компонентов по SSH")
    choice = ui.choose(TITLE, options, text, "Пропустить" if first else "Назад", default=0 if first else 1)
    if not choice or not modes:
        return
    if can_protect and choice == len(options):
        if not ui.approve(TITLE, ["При изменении компонентов через Telegram понадобится доступ к SSH.",
                                  "Это касается и других компонентов. Настройки остальных категорий сохранятся.",
                                  "Для локальной консоли подтверждение по SSH не требуется."]):
            return
        az_approval.configure(root, "add-components")
        return console(root, first=first, notice="Подтверждение включено. Звонки пока не включались.")
    mode = modes[choice - 1]
    offer = preview(root, mode)
    if ui.approve(TITLE, offer["text"].splitlines()):
        with az_audit.console(root, "whatsapp"):
            if mode == "prepare":
                print("Скачиваю и проверяю пакет…", flush=True)
            answer = apply(root, mode, offer["digest"], lambda: None)
        if mode == "prepare":
            # Re-probe from scratch. No service changes on the download ticket.
            return console(root, first=first, notice=answer["text"])
        ui.choose(TITLE, [], answer["text"], exit_text="Продолжить" if first else "К компонентам")


def offline_pack():
    if HERE.parts[-2:] == ("overlay", "bin"):
        source = HERE.parents[1] / "calls-linux-amd64"
        if os.path.lexists(source):
            return source
    return None


def main(argv):
    root = Path("/")
    need(os.geteuid() == 0, "Нужен root.")
    if argv == ["--wait-wg"]:
        linux.wait_wg()
    elif argv == ["--boot-dco"]:
        current = read(root, STATE)
        if not current and read(root, PENDING):
            return  # Activation already loaded and verified the driver before the restart.
        if current and current["module"] and not read(root, PENDING):
            own_files(root, current, True)
            if not linux.boot_pools_ok(current):
                print("Изменилась схема подсетей OpenVPN. Сохранён штатный запуск без модуля звонков.")
                return
            linux.switch_driver(current["module"], True, boot=True)
    elif argv == ["--recover"]:
        with locked(root):
            if os.path.lexists(root / PENDING):
                restore(root)
                disarm(root)
    elif len(argv) == 3 and argv[0] == "--prepare-kernel":
        with locked(root):
            need(not os.path.lexists(root / PENDING), RECOVER)
            need(argv[1] in linux.kernels.EXTRA, "Нет проверенного комплекта для этого ядра.")
            try:
                linux.kernels.install(root, argv[1], Path(argv[2]))
            except linux.PROBE_ERRORS:
                raise Refused("Проверьте пакет calls-4, состав и контрольные суммы дополнения.") from None
        print("Проверены модули для " + argv[1] + ". Работающие службы не переключались.")
    elif argv == ["--prepare"]:
        source = offline_pack()
        if source is not None:
            with locked(root):
                need(not os.path.lexists(root / PENDING), RECOVER)
                need(not os.path.lexists(root / STATE), "Сначала отключите обработку звонков.")
                stage(root, source)
        else:
            need(not os.path.lexists(root / PENDING), RECOVER)
            if not delivery.inventory(root):
                print("Пакет уже установлен.")
                return
            offer = package_plan(root)
            apply(root, "prepare", offer["digest"], lambda: None)
        print(PREPARED)
    elif argv in (["--first"], ["--menu"]):
        if argv == ["--first"]:
            if (not sys.stdin.isatty() or not Path(linux.PROGRAM).is_file()
                    or os.path.lexists(root / STATE) or os.path.lexists(root / PENDING)):
                return
            # Keep the existing offline install path. Never look for files
            # next to an installed program or fetch anything on a skipped offer.
            source = offline_pack()
            if source is not None:
                stage(root, source)
        console(root, first=argv == ["--first"])
    else:
        raise SystemExit(2)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Refused as exc:
        sys.exit(str(exc))
    except (EOFError, KeyboardInterrupt):
        sys.exit("Операция прервана.")
    except linux.PROBE_ERRORS:
        sys.exit(ERROR)
