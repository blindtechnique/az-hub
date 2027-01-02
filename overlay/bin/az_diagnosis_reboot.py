"""Read-only, card-independent service checks shared by the console and Doctor IPC."""
import os
from pathlib import Path

import az_boot as boot
import az_calls as calls
import az_calls_linux as linux
import az_kmod
import az_diagnosis_repair as repair

READY = "Готовность к перезагрузке"
CALLS = "Звонки WhatsApp"
UNKNOWN = "не подтверждено"
ERRORS = linux.PROBE_ERRORS + (ImportError,)


def settings(root):
    if os.path.lexists(root / calls.PENDING):
        return None, "Изменение звонков не завершено. Сначала проверьте восстановление компонента."
    try:
        spec = calls.read(root, calls.STATE)
        if spec:
            calls.own_files(root, spec, True)
        return spec, ""
    except ERRORS:
        return None, "Не удалось сверить настройки звонков и файлы systemd. Проверьте компонент."


def routes(disk):
    try:
        return set(linux.policy(from_disk=disk))
    except ERRORS:
        return set()


def inventory(selected):
    rows = {}
    for dev, (_, unit) in linux.UNITS.items():
        try:
            p = linux.properties(unit)
        except ERRORS:
            p = {}
        if p.get("ActiveState") == "inactive" and dev not in selected and p.get("UnitFileState") != "enabled":
            continue
        rows[dev] = p
    return rows


def dco(dev):
    try:
        reported = linux.dco_status(dev)[0]
        return reported if reported == (dev in linux.devices()) else None
    except ERRORS:
        return None


def dco_text(dev):
    return "DCO " + {True: "вкл.", False: "выкл.", None: "неизвестно"}[dco(dev)]


def current(dev, props, spec):
    active = props.get("ActiveState") == "active"
    label = linux.label(dev)
    if not active:
        return label + " · " + {"inactive": "остановлен", "failed": "ошибка запуска"}.get(
            props.get("ActiveState"), "состояние неизвестно")
    kind = linux.UNITS[dev][0]
    if kind == "ovpn":
        label += " · " + dco_text(dev)
    if not spec or dev not in spec["devices"]:
        return label + " · вне компонента"
    try:
        linux.running(dev, props, True)
        if kind == "ovpn" and not linux.dco_ready(spec["module"]):
            if linux.native_dco(linux.driver()):
                return label + " · штатный драйвер без обработки звонков"
            return label + " · модуль звонков не подтверждён"
        if kind == "vless":
            inputs = linux.active_vless_transports()
            if not inputs:
                return label + " · проверьте сборку и входы Xray"
            label = linux.label(dev, inputs)
        if props.get("NeedDaemonReload") != "no":
            return label + " · нужна сверка systemd"
    except ERRORS:
        return label + " · проверьте обработчик звонков"
    return label + " · обработчик работает"


def call_report(spec, problem, rows):
    lines = [CALLS, problem or ("Компонент включён" if spec else "Компонент выключен")]
    if spec:
        try:
            if linux.verify(Path("/") / linux.PACK, allow_previous=True):
                lines.append("Установлен предыдущий пакет. Проверьте обновление в «Компонентах».")
        except ERRORS:
            lines.append("Целостность пакета звонков не подтверждена.")
        live, saved = routes(False), set(spec["nets"])
        lines.append("Сети ретрансляторов AntiZapret · " + (
            f"совпадают, {len(saved)}" if live == saved else
            "проверьте списки и исключения" if live else "проверка не удалась или нет разрешённых сетей"))
        if routes(True) != saved:
            lines.append("После загрузки списки с диска могут изменить маршруты звонков.")
    if not rows:
        lines.append("Нет работающих или включённых служб VPN.")
    if not problem:
        lines.extend(current(dev, props, spec) for dev, props in rows.items())
    lines.append("\nДля проверки выданного профиля откройте «Проверить подключение → Не работают звонки WhatsApp».")
    return "\n".join(lines)


def next_driver(spec, kernel, native):
    if not spec.get("module"):
        return "вне компонента"
    if native != "готов":
        return "сначала проверьте штатный DCO"
    if not linux.boot_pools_ok(spec):
        return "проверьте подсети UDP и TCP"
    try:
        problem = linux.module_issue(spec["module"], kernel, boot.view())
        if problem:
            return problem
    except ERRORS:
        return "не удалось проверить образ ядра, модуль или ограничения загрузки"
    return "модуль подходит"


def vless_boot(props):
    if props.get("UnitFileState") == "enabled":
        return "автозапуск"
    try:
        timer = repair.unit_properties(Path("/"), repair.SYNC_TIMER,
                                       ("Id", "ActiveState", "UnitFileState", "Triggers", "NeedDaemonReload"))
        if (timer.get("ActiveState") == "active" and timer.get("UnitFileState") == "enabled"
                and timer.get("NeedDaemonReload") == "no" and "az-vless-sync.service" in timer.get("Triggers", "").split()):
            return "запуск через таймер " + repair.SYNC_TIMER
    except ERRORS:
        return "не удалось проверить таймер запуска"
    return "проверьте таймер " + repair.SYNC_TIMER


def forecast(spec, problem, rows, kernel):
    running = os.uname().release
    lines = [READY, "Сейчас · " + (running if az_kmod.KERNEL.fullmatch(running) else UNKNOWN)]
    if not kernel:
        lines += ["Следующее ядро неизвестно. Проверьте выбор загрузчика.",
                  "Ссылка /boot/vmlinuz не подтверждает выбор ядра."]
    else:
        lines.append("Выбор GRUB · " + kernel + (" (без смены ядра)" if kernel == running else " (смена ядра)"))
        if not boot.images_ok(Path("/"), kernel):
            lines.append("Не перезагружайте сервер до проверки образа ядра и initrd.")
            kernel = ""
        else:
            try:
                if az_kmod.incomplete(kernel):
                    lines.append("Установка ядра не завершена. Проверьте dpkg --audit.")
                    kernel = ""
            except boot.ERRORS:
                lines.append("Статус пакетов ядра неизвестен. Проверьте dpkg --audit.")
    if problem:
        lines.append(problem)
    confirmed = True
    if spec:
        if routes(True) != set(spec["nets"]):
            confirmed = False
            lines.append("Для звонков не подтверждено совпадение маршрутов AntiZapret на диске.")
        try:
            linux.verify(Path("/") / linux.PACK, allow_previous=True)
        except ERRORS:
            confirmed = False
            lines.append("Не удалось проверить пакет звонков. Проверьте его целостность.")
    ovpn = [d for d in rows if linux.UNITS[d][0] == "ovpn"]
    if ovpn:
        native = boot.availability(kernel, "ovpn")
        for dev in ovpn:
            props = rows[dev]
            startup = {"enabled": "автозапуск", "disabled": "автозапуск выключен",
                       "masked": "заблокирован"}.get(props.get("UnitFileState"), "автозапуск неизвестен")
            state = "работает" if props.get("ActiveState") == "active" else "работа не подтверждена"
            if props.get("ActiveState") == "active":
                state += " · " + dco_text(dev)
            lines.append(linux.label(dev) + " · " + state + " · " + startup)
        lines.append("Штатный модуль DCO · " + native)
        if spec and spec["module"]:
            status = next_driver(spec, kernel, native) if kernel else "ядро неизвестно"
            if status == "модуль подходит" and not confirmed:
                status = "проверьте пакет и списки AntiZapret"
            lines.append("Звонки через OpenVPN · " + status)
            if native == "готов" and status != "модуль подходит":
                lines.append("При несовместимости останется штатный DCO без обработки звонков.")
    if any(linux.UNITS[d][0] == "wg" for d in rows):
        lines.append("Модуль WireGuard · " + boot.availability(kernel, "wireguard"))
    if any(d.endswith("-awg") for d in rows) and az_kmod.layer_enabled():
        lines.append("Модуль AWG 2.0 · " + boot.availability(kernel, "amneziawg"))
    if "vless" in rows:
        lines.append("VLESS · " + vless_boot(rows["vless"]))
    if spec:
        for dev in spec["devices"]:
            if linux.UNITS[dev][0] in ("ovpn", "vless"):
                continue
            props = rows.get(dev, {})
            if props.get("UnitFileState") != "enabled" or props.get("ActiveState") != "active":
                lines.append(linux.label(dev) + " · проверьте запуск службы")
            elif linux.UNITS[dev][0] == "wg" and linux.properties(linux.wg_unit(dev)).get("ActiveState") != "active":
                lines.append(linux.label(dev) + " · проверьте обработчик звонков")
        lines.append("Обработчики WG, AWG и VLESS не зависят от модуля звонков OpenVPN.")
    if not spec and not problem:
        lines.append("Звонки WhatsApp · выключены")
    lines.append("\nЭто прогноз при текущих настройках. После загрузки проверьте фактическое состояние служб.")
    return "\n".join(lines)


def report(root, detail=False):
    if root != Path("/") or os.geteuid() != 0:
        return dict(text="Проверка доступна только на установленном сервере.")
    spec, problem = settings(root)
    rows = inventory(spec["devices"] if spec else ())
    try:
        text = call_report(spec, problem, rows) if detail else forecast(spec, problem, rows, boot.selected(root))
    except ERRORS:
        text = "Проверка не завершена. Проверьте доступ к модулям и службам в общей диагностике."
    return dict(text=text)
