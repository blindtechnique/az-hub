"""Common archive validation and command selection. No Telegram dependencies."""
import gzip
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import time
import struct
import tarfile
import tempfile

MAX_ARCHIVE = 2 * 1024**3
MAX_HEADER = 65536
MAGIC = b"AWG-ENC-1\n"
ARCHIVE_PART = 18 * 1024 * 1024
JOB_FAILED = "⚠️ Задание не завершено. Проверьте сервер и повторите вручную."
NO_PASSWORD = "🔐 Отправка пропущена. Сохраните личный пароль в разделе «Бэкап». Расписание сохранено."


def archive_caption(label, name, index, count, digest):
    caption = label + " · " + name
    if count > 1:
        caption += f" · часть {index} из {count}\nСоберите все части по порядку перед восстановлением."
    caption += "\n🔐 Архив зашифрован. Храните пароль отдельно от копии."
    return caption + "\nSHA256 всего архива\n<code>" + digest + "</code>"


def guide_caption(name):
    if name == "restore.txt":
        return "Сохраните restore.txt вместе с обоими архивами. Мастер сам проверит их при переносе."
    return "Инструкция для ручного восстановления."


def sealed(path):
    with path.open("rb") as stream:
        return stream.read(len(MAGIC)) == MAGIC


def valid_password(value):
    return (type(value) is str and 12 <= len(value) <= 128 and value.isprintable()
            and value == value.strip() and not value.startswith("/"))

LABEL = {"hub": "AZ-Hub", "stock": "AntiZapret", "awg": "Прежний AWG"}


def send_header(conn, value):
    body = json.dumps(value, separators=(",", ":")).encode()
    if not 0 < len(body) <= MAX_HEADER:
        raise ValueError
    conn.sendall(struct.pack("!I", len(body)) + body)


def read_exact(conn, size):
    buf = bytearray()
    while len(buf) < size:
        block = conn.recv(size - len(buf))
        if not block:
            raise EOFError
        buf.extend(block)
    return bytes(buf)


def header(conn, **kwargs):
    size, = struct.unpack("!I", read_exact(conn, 4))
    if not 0 < size <= MAX_HEADER:
        raise ValueError
    return json.loads(read_exact(conn, size).decode(), **kwargs)


def receive(conn, path, size):
    if type(size) is not int or not 0 < size <= MAX_ARCHIVE:
        raise ValueError
    with path.open("xb") as dst:
        os.fchmod(dst.fileno(), 0o600)
        while size:
            block = conn.recv(min(size, 256 * 1024))
            if not block:
                raise EOFError
            dst.write(block)
            size -= len(block)


def archive_type(path):
    # No extraction here. The selected backend verifies the local signature
    # or issuance receipt before trusting any content.
    with gzip.open(path, "rb") as stream:
        size = 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_ARCHIVE:
                raise ValueError("size")
    names = set()
    with tarfile.open(path, "r|gz") as archive:
        for index, member in enumerate(archive):
            if index >= 100000:
                raise ValueError("count")
            names.add(Path(member.name).parts[0] if Path(member.name).parts else "")
    if "hub" in names and "MANIFEST" in names:
        return "hub"
    if "amneziawg" in names and "MANIFEST" in names:
        return "awg"
    if {"wireguard", "easyrsa3"} <= names:
        return "stock"
    raise ValueError("format")


class RecoveryNotice(ValueError):
    pass


def backup_command(bundle, kind, outgoing=None):
    """Only explicit VPS jobs and recovery snapshots use the persistent default."""
    if kind == "stock":
        return bundle("stock-backup", *(("--outgoing", outgoing) if outgoing else ()))
    cmd = bundle("hub-backup", "backup")
    if outgoing:
        name = time.strftime("hub-%Y%m%d-%H%M%S-") + secrets.token_hex(4) + ".tar.gz"
        cmd.append(str(outgoing / name))
    return cmd


def backup_info(kind, rc, out, store):
    lines = out.splitlines()
    path = Path(lines[-1]) if lines else Path()
    prefix = "backup" if kind == "stock" else "hub"
    if (rc or path.parent != store or not re.fullmatch(prefix + r"-[\w.-]+\.tar\.gz\.enc", path.name)
            or path.is_symlink() or not path.is_file() or not sealed(path)):
        raise ValueError("archive")
    checksum = re.fullmatch(r"SHA256 ([0-9a-f]{64})", lines[-2]) if len(lines) >= 2 else None
    return path, checksum[1] if checksum else ""


def legacy_command(legacy, path):
    return [legacy, "restore", str(path), "--preserve-profiles"]


def plan_command(kind, path, bundle, legacy):
    if kind == "stock":
        cmd = bundle("stock-backup", "check", path)
    elif kind == "hub":
        cmd = bundle("hub-backup", "restore", path, "--plan")
    else:
        cmd = [*legacy_command(legacy, path), "--plan"]
    return cmd


def plan_text(kind, rc, out, err):
    if rc:
        reason = "Проверьте подпись, совместимость и состав копии. Для переноса используйте инструкцию."
        if kind == "stock" and "Архив изменит ключи, профили WG" in err:
            reason = ("После создания копии изменились ключи, профили WG или сертификаты OpenVPN. "
                      "Используйте копию с текущими правами доступа.")
        elif kind == "stock":
            reason = ("Принимаются только штатные копии, выданные этим сервером через AZ-Hub. "
                      "Проверьте также, что в /root нет старого backup*.tar.gz и каталогов распаковки.")
        elif "Архив изменит ключи, настройки или выданные конфигурации AWG" in err or "Откат изменит клиентов AWG" in err:
            reason = "Ключи, файлы или сроки AWG отличаются от действующих. Выберите более свежую копию."
        elif "Изменилась защита VLESS" in err:
            reason = "Параметры защиты VLESS изменились. Выберите копию с действующими ключами."
        raise RecoveryNotice(LABEL[kind] + " не прошёл проверку. " + reason)
    if kind == "stock":
        return ("Профили WG, ключи и список отозванных сертификатов OpenVPN совпадают. Перед записью проверим их снова. "
                "AntiZapret сохранит текущую базу, восстановит настройки, выполнит скрипты из копии и перезагрузит VPS. "
                "Проверьте доступ к консоли хостера.")
    plan = (err + "\n" + out).strip()
    if "Подтвердите список через SSH" in plan or "Уйдут или изменятся" in plan:
        raise RecoveryNotice("Изменятся клиенты или сроки AWG. Проверьте план и подтвердите замену через SSH.")
    if len(plan) > 1600:
        raise RecoveryNotice("План слишком длинный для проверки в чате. Проверьте его целиком через SSH с --plan.")
    warning = ("Будут сохранены профили, сроки, статистика и настройки OpenVPN. Возможен перезапуск AWG.\n"
               if kind == "awg" else "")
    return LABEL[kind] + "\n" + warning + plan


def remember(dest, path, boot):
    if dest.exists():
        raise RecoveryNotice("Сначала завершите или отмените предыдущий перенос AZ-Hub.")
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        copy = Path(tmp)/"resume"
        with path.open("rb") as src, copy.open("xb") as dst:
            os.fchmod(dst.fileno(), 0o600)
            shutil.copyfileobj(src, dst)
        dest.with_suffix(".boot").write_text(boot.read_text())
        os.link(copy, dest)


def stock_command(bundle, digest, lock, *, role=None):
    import hub_update

    unit = "az-hub-stock-restore"
    cmd = ["systemd-run","--unit="+unit,"--on-active=15s","--timer-property=RemainAfterElapse=no","--collect",
           *hub_update.job_properties("restore"),
           "--setenv=AWG_CLIENT_SH_LOCK="+lock,
           *(["--setenv=AZ_HUB_JOB_ROLE="+role] if role is not None else []),
           *bundle("stock-backup","restore-safe",digest)]
    return cmd
