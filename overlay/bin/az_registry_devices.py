"""Device lifecycle, recovery of interrupted issuance and HWID changes."""
from collections.abc import Callable
from pathlib import Path
import re
import secrets
from typing import TextIO

import az_connections
import az_identity
from az_identity import Record
from az_registry_cards import service
from az_registry_inventory import fingerprint
from az_registry_store import access_module, validate_devices

DEVICE_OPS = ("device-add", "device-limit", "device-rename", "device-issue", "device-revoke", "device-hwid", "device-clean", "device-recover")
DEVICE_SERVICES = ("antizapret", "vpn", "antizapret31", "vpn31", "antizapret3", "vpn3", "vless", "ovpn")


def device_command(root: Path, argv: list[str], expected: str = "") -> str | None:
    import subprocess
    if Path(root).resolve() != Path("/"):
        raise ValueError("Выпуск и отзыв доступны только в установленной системе")
    # Old helpers reject this leading option before any credential mutation.
    try:
        cmd = ["/usr/local/bin/" + argv[0], "--device-key", expected or "new", *argv[1:]]
        if argv[0] == "az-vless":
            from az_job_limits import vless_command
            cmd = vless_command(cmd[1:])
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=100)
        match = re.search(rb"^AZ_DEVICE_REF=([a-f0-9]{64})$", proc.stdout, re.M)
        return match[1].decode() if match else None
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Команда протокола не завершилась успешно. Проверьте Доктор и карточку перед повтором.") from None


def apply(root: Path, path: Path, groups: dict[str, Record], view: dict[str, Record],
          op: str, key: str, arg: str, confirm: str, lock: TextIO | None, authorize: Callable[[], None] | None,
          *, command: Callable[[Path, list[str], str], str | None], inspect: Callable[[Path], Record],
          save: Callable[[Path, dict[str, Record]], None], check_speed: Callable[[Record, str], None]) -> Record:
    """The outer action lock serializes registry writers, including backup.
    Release the inner registry lock before taking any protocol lock.
    """
    import fcntl
    card = view.get(key)
    if not card:
        raise ValueError("Откройте карточку заново")
    group = groups.setdefault(key, dict(refs=[r["ref"] for r in card["profiles"]], description="", public=[]))
    devices = group.setdefault("devices", {})
    cap = group.get("device_limit", 0)
    did, _, value = arg.partition(" ")
    device = devices.get(did)
    rows = [r for r in card["profiles"] if device and r["ref"] in device["refs"]]
    if op not in ("device-add", "device-limit") and not device:
        raise ValueError("Устройство не найдено")
    if device and any(r["name"] != "azd" + did or r["service"] not in DEVICE_SERVICES for r in rows):
        raise ValueError("Изменились ключи или имена. Проверьте карточку")
    pending = device.get("pending") if device else None
    if pending and op not in ("device-recover", "device-limit", "device-add"):
        raise ValueError("Сначала проверьте незавершённый выпуск в карточке устройства")
    recovered = None
    if op in ("device-clean", "device-revoke") and not set(group["refs"]) - set(device["refs"]):
        raise ValueError("Сначала добавьте основной профиль")
    if op == "device-recover":
        if not pending:
            raise ValueError("Нет незавершённого выпуска")
        matches = [(owner,r) for owner,other in view.items() for r in other["profiles"]
                   if r["name"] == "azd"+did and r["service"] == pending]
        if len(matches) > 1 or (matches and matches[0][0] in groups):
            raise ValueError("Профиль уже привязан. Проверьте карточки вручную")
        if matches:
            check_speed(group, pending)
            recovered = matches[0][1]["ref"]
            if pending == "ovpn" and access_module().router_certificate(root, "azd"+did)["ref"] != recovered:
                raise ValueError("Сертификат роутера изменился")
            title = (f"После прерванного выпуска найден {pending} · azd{did} · {recovered[:16]}. "
                     "Привязать этот ключ? Подтвердите только если это нужный профиль.")
        else:
            title = "Ключ не найден. Очистить отметку о выпуске? Это не отзывает доступ. Сначала проверьте службу."
    elif op == "device-clean":
        missing = set(device["refs"]) - {r["ref"] for r in rows}
        if not missing:
            raise ValueError("Все ключи на месте")
        title = (f"Отвязать отсутствующие записи ({len(missing)}) от устройства {device['label']}? "
                 "Это не отзывает доступ. Подтвердите, только если эти ключи уже удалены или истекли.")
    elif op in ("device-add", "device-rename"):
        value = (arg if op == "device-add" else value).strip()
        if not 1 <= len(value) <= 48 or not value.isprintable():
            raise ValueError("Введите название от 1 до 48 символов")
        if any(d["label"].casefold() == value.casefold() for i, d in devices.items()
               if op == "device-add" or i != did):
            raise ValueError("Такое устройство уже есть")
        if op == "device-add" and cap and len(devices) >= cap:
            raise ValueError("Лимит исчерпан. Отзовите устройство или увеличьте лимит")
        title = ("Добавить устройство " if op == "device-add" else "Новое название устройства · ") + value
    elif op == "device-limit":
        if not re.fullmatch("[0-9]{1,3}", arg) or 0 < int(arg) < len(devices):
            raise ValueError("Введите 0 или число от количества зарегистрированных устройств до 999")
        title = "Лимит устройств · " + (str(int(arg)) if int(arg) else "без ограничений")
    elif op == "device-issue":
        parts = value.split()
        if len(parts) != 3:
            raise ValueError("Укажите протокол, срок и вариант")
        svc, ttl, preset = parts
        check_speed(group, svc)
        name = "azd" + did
        if svc not in DEVICE_SERVICES or card["missing"] or any(
                r["name"] == name and r["service"] == svc for other in view.values() for r in other["profiles"]):
            raise ValueError("Профиль занят или недоступен")
        if svc == "ovpn":
            if ttl != "3650" or preset != "default":
                raise ValueError("Для роутера используется общий срок карточки")
            access_module().router_certificate(root, name, new=True)
            cmd = ["ovpn", "add", name]
        elif svc == "vless":
            if not re.fullmatch("[0-9]{1,4}", ttl) or preset != "default":
                raise ValueError("Укажите срок VLESS в днях")
            cmd = ["az-vless", "add", name, "--days", ttl]
        else:
            if not re.fullmatch("0|[1-9][0-9]{0,3}[mhd]", ttl) or preset not in ("default","testa","testb","testc"):
                raise ValueError("Проверьте срок и вариант AWG")
            cmd = ["awg-client", "add", name, svc]
            if ttl != "0":
                cmd.extend(["--ttl", ttl])
            if preset != "default":
                cmd.extend(["--client-preset", preset])
        if svc == "ovpn":
            title = (f"Отдельный ключ OpenVPN UDP · {device['label']}\n"
                     "Сертификат на 3650 дней. Срок доступа, режимы, квота и скорость общие с карточкой. "
                     "Состав выданных ссылок не изменится.")
        else:
            protocol = "VLESS" if svc == "vless" else "AmneziaWG · " + ("AntiZapret" if svc.startswith("anti") else "Полный VPN")
            title = (f"Новый ключ · {device['label']} · {protocol} ({svc}) · " +
                     ("бессрочно" if ttl == "0" else ttl + (" дн." if svc == "vless" else "")) +
                     "\nОбщий срок, пауза и лимит трафика действуют и на это устройство.")
        if svc not in ("vless", "ovpn"):
            title += "\n" + {"default":"Стандартный", "testa":"Имитация QUIC", "testb":"Имитация DNS",
                             "testc":"Случайный пакет"}[preset]
    elif op == "device-hwid":
        vl: Record = next((r for r in rows if r["service"] == "vless"), {})
        if not vl or value not in ("bind", "reset", "off"):
            raise ValueError("Нужен профиль VLESS")
        title = {"bind":"Привязать подписки VLESS к первому X-HWID", "reset":"Сбросить привязку и принять первый новый X-HWID",
                 "off":"Разрешить обновление подписок без HWID"}[value]
        title += "\n" + device["label"] + ". Без заголовка приложение не обновит защищённую подписку. Скачанные ключи продолжат работать."
    else:
        if len(rows) != len(device["refs"]):
            # Missing records may indicate a broken installation. Never claim revocation.
            raise ValueError("Часть ключей отсутствует. Проверьте службы и восстановите доступ к профилям")
        title = "Отозвать устройство " + device["label"] + " и удалить его ключи (" + str(len(rows)) + ")? Вернуть их этой кнопкой нельзя."
    token = fingerprint(op, key, arg, card["revision"], recovered)[:24]
    if not confirm:
        return dict(confirm=token, title=title)
    if confirm != token:
        raise ValueError("План изменился. Откройте карточку заново")

    if authorize:
        authorize()

    def commit() -> None:
        if not group["refs"]:
            raise ValueError("Нельзя оставить карточку без основного профиля")
        group["generation"] = secrets.token_hex(12)
        validate_devices(group)
        save(path, groups)

    def forget_key(ref: str) -> None:
        for refs in (device["refs"], group["refs"], group["public"]):
            if ref in refs:
                refs.remove(ref)
        group.get("wg_delivery", {}).pop(ref, None)
        group.get("expired_awg", {}).pop(ref, None)
        grant = group.get("share")
        if grant:
            grant["items"] = [item for item in grant["items"] if item["ref"] != ref]
            if not grant["items"]:
                del group["share"]

    def invoke(cmd: list[str], expected: str = "") -> tuple[list[Record], str | None]:
        # Check before each irreversible step. Finish recording a completed
        # step even if permission is withdrawn while its helper is running.
        if authorize:
            authorize()
        if lock is None:
            raise ValueError("Для выпуска или отзыва ключа требуется блокировка реестра")
        fcntl.flock(lock, fcntl.LOCK_UN)
        try:
            if cmd[0] == "ovpn":
                import subprocess
                try:
                    receipt = access_module().router_command(root, cmd[2], expected, authorize)
                except (OSError, subprocess.SubprocessError) as exc:
                    raise ValueError("Проверьте сертификат и незавершённый выпуск OpenVPN") from exc
            else:
                receipt = command(root, cmd, expected)
        finally:
            fcntl.flock(lock, fcntl.LOCK_EX)
        return inspect(root)["records"], receipt

    if op == "device-limit":
        group["device_limit"] = int(arg)
        did = ""
    elif op == "device-add":
        did = secrets.token_hex(6)
        if any(did in g.get("devices", {}) for g in groups.values()) or any(
                r["name"] == "azd" + did for c in view.values() for r in c["profiles"]):
            raise ValueError("Повторите регистрацию")
        group["owner_name"] = card["name"]
        devices[did] = dict(label=value, refs=[], device_id=az_identity.new_id())
    elif op == "device-rename":
        device["label"] = value
    elif op == "device-clean":
        for ref in missing:
            forget_key(ref)
    elif op == "device-recover":
        if recovered:
            if pending == "vless":
                az_connections.first_vless(group, card["profiles"])
            group["refs"].append(recovered)
            device["refs"].append(recovered)
        device.pop("pending")
    elif op == "device-issue":
        device["pending"] = svc
        commit()
        records, receipt = invoke(cmd)
        found = [r["ref"] for r in records if r["name"] == name and service(r) == svc]
        if found != [receipt] or any(found[0] in g["refs"] for g in groups.values()):
            raise ValueError("Проверьте отдельный профиль " + name + ". Автоматическая привязка невозможна")
        device.pop("pending")
        if svc == "vless":
            az_connections.first_vless(group, card["profiles"])
        group["refs"].extend(found)
        device["refs"].extend(found)
    elif op == "device-hwid":
        invoke(["az-vless", "device-binding", vl["name"], value], vl["ref"])
    else:
        for row in rows:
            cmd = (["az-vless", "delete", row["name"]] if row["service"] == "vless" else
                   ["ovpn", "del", row["name"]] if row["service"] == "ovpn" else
                   ["awg-client", "del", row["name"], row["service"]])
            if row.get("certificate_record") in ("R","E"):
                records = inspect(root)["records"]
            else:
                records, _ = invoke(cmd, row["ref"])
            retained = next((r for r in records if r["ref"] == row["ref"]), None)
            if retained and retained.get("certificate_record") in ("R","E"):
                # EasyRSA keeps the revoked serial. Hide that exact record only.
                groups[secrets.token_hex(10)] = dict(refs=[row["ref"]], description="", public=[], retired=True)
            elif retained:
                raise ValueError("Ключ остался в реестре протокола. Проверьте Доктор")
            forget_key(row["ref"])
            commit()
        del devices[did]
        did = ""
    commit()
    return dict(saved=True, id=key, device=did)
