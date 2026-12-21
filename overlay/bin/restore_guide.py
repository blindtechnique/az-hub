"""Shared, data-only recovery receipt and human-readable SSH instructions."""
from collections.abc import Collection, Mapping
from pathlib import Path
import json
import re
import sys
import time

LABEL = {"hub": "AZ-Hub", "stock": "AntiZapret"}


# File name, SHA-256 digest and number of delivered parts.
Archive = tuple[str, str, int]


def validate(kind: str, name: str, digest: str, count: int) -> None:
    pattern = {"stock": r"backup-[A-Za-z0-9._-]+[.]tar[.]gz(?:[.]enc)?|stock-[0-9]{8}-[0-9]{6}-[a-f0-9]{8}[.]enc[.]tar[.]gz",
               "hub": r"hub-[A-Za-z0-9._-]+[.]tar[.]gz(?:[.]enc)?"}
    if (kind not in pattern or not re.fullmatch(pattern[kind], name) or len(name) > 220
            or not re.fullmatch("[0-9a-f]{64}", digest) or not 1 <= count <= 999):
        raise ValueError("Неверная запись архива в restore.txt")


def read(path: Path) -> dict[str, Archive]:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        raise ValueError("Нужен обычный файл restore.txt из доверенной копии")
    records = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.startswith("AZH1"):
            continue
        fields = line.split()
        if len(fields) != 5 or fields[0] != "AZH1" or fields[1] in records:
            raise ValueError("Повреждён или неоднозначен restore.txt")
        _, kind, digest, count, name = fields
        validate(kind, name, digest, int(count))
        records[kind] = (name, digest, int(count))
    if set(records) != set(LABEL):
        raise ValueError("В restore.txt нужны обе записи. Для старых копий используйте --manual")
    return records


def render(records: Mapping[str, Archive], missing: Collection[str], versions: str) -> str:
    lines = ["Восстановление AntiZapret и AZ-Hub", time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
             versions, "", "Сохраните файлы вне VPS. В архивах есть приватные ключи.",
             "Токен бота сохраните отдельно вместе с ID администраторов, доступом к DNS и параметрами установки."]
    if any(row[0].endswith(".enc.tar.gz") for row in records.values()):
        lines.append("Переход со старого обновлятора. Оба файла .enc.tar.gz зашифрованы. Используйте --recover с этой инструкцией. "
                     "Сохраните пароль из /var/lib/az-hub-schedules/vps-password отдельно от архива.")
    elif any(row[0].endswith(".enc") for row in records.values()):
        lines.append("Для .enc нужен пароль, заданный при создании. Сохраните его отдельно от комплекта. "
                     "Суммы относятся к зашифрованным файлам. Мастер спросит пароль и после перезагрузки.")
    for kind, (name, digest, count) in records.items():
        validate(kind, name, digest, count)
        path = Path(name)
        lines.extend(["", LABEL[kind] + " · SHA256"])
        lines.append(f"AZH1 {kind} {digest} {count} {name}")
        if count > 1:
            lines.extend([f"Загрузите все {count} частей. Мастер соберёт их сам. Только для ручного переноса в пустом каталоге выполните",
                          f"cat {path.name}.part??? > {path.name}"])
    if missing:
        lines.append("\nДоставка не подтверждена для " + ", ".join(LABEL[k] for k in missing) + ". Проверьте комплект.")
    if "stock" not in records or "hub" not in records:
        lines.append("Это неполная инструкция. Для автоматической проверки запросите «Оба архива и инструкция». Не переименовывайте этот файл в restore.txt. Для ручной проверки нужны суммы обоих архивов.")
    lines.append("""
Если сервер доступен
Откройте «Восстановить» в личном чате бота. Для отката только AZ-Hub выберите его отдельно.
Полное восстановление заменяет штатные ключи и перезагружает VPS. Сначала сохраните
текущее состояние и проверьте доступ к консоли хостера. После загрузки продолжите с AZ-Hub.
Прежний архив AWG имеет свой пункт. Для .enc используйте сохранённый пароль того же аккаунта или восстановление через SSH.

Если исходный VPS потерян
На чистом VPS бот пока не нужен. Скопируйте в /root оба архива (или все их части) и restore.txt из полного комплекта.
Используйте только свой сохранённый комплект. Копия инструкции из неизвестного источника небезопасна.
В каталоге совместимой версии AZ-Hub выполните по SSH от root
bash install.sh --recover --plan
bash install.sh --recover
Мастер сам проверит оба архива по restore.txt и запустит штатную установку AntiZapret.
Для старых архивов без restore.txt укажите --manual и вставьте сохранённые суммы по запросу.
Повторите параметры сети. Проверьте SSH во втором окне и перезагрузите VPS по подсказке.
После входа продолжите той же сохранённой версией
bash /var/lib/az-hub/recovery/project/install.sh --recover
Проверьте план возврата ключей. Подключите бота после переноса. Не запускайте две копии с одним токеном.

Ручной перенос, если мастер недоступен. Выберите один способ восстановления.
1. Сверьте SHA256 с заранее сохранёнными суммами. При несовпадении остановитесь.
2. Для зашифрованной копии AntiZapret используйте мастер --recover выше. Штатный установщик не читает .enc.
Для прежней открытой копии загрузите в /root ровно один штатный backup-*.tar.gz.
Оригинал храните отдельно. Установщик использует и удаляет загруженную копию.
На уже установленной базе штатное восстановление запускается командой /root/antizapret/client.sh 9.
Она заменяет ключи, запускает пользовательские скрипты и может перезагрузить VPS.
3. Проверьте WireGuard и OpenVPN. Верните прежние адреса, подсети, DNS, порты и HTTPS.
4. Установите совместимую версию AZ-Hub с теми же компонентами. Оставьте новые реестры
и статистику пустыми. Не запускайте две копии бота с одним токеном.
5. Загрузите архив hub-*.tar.gz или hub-*.tar.gz.enc в /root под исходным именем. Команды ниже выполняйте от root.
Сначала изучите план. Применение возвращает старые ключи, в том числе отозванные после снимка.
По умолчанию ссылки заменяются. Чтобы сохранить их вместе с публикациями, добавьте --keep-links
к ОБЕИМ командам только после проверки домена и прав.""")
    file, sha, _ = records.get("hub", ("hub-ИМЯ.tar.gz", "ДОВЕРЕННАЯ_СУММА", 1))
    cmd = f"python3 -IB /opt/antizapret-awg/components.pyz hub-backup restore /root/{file} --migrate --sha256 {sha}"
    lines.extend(["", cmd + " --plan", "", "Только после проверки плана", cmd + " --apply --accept-clients",
                  "", "6. Настройте бота и проверьте администраторов, отозванные ключи, Доктор, трафик и прежние подключения.",
                  "При необходимости скачайте геобазы через «Информация → Геолокация → Обновить базы».",
                  "Руководство https://github.com/blindtechnique/az-hub/blob/main/docs/hub-backup.md"])
    return "\n".join(lines)


if __name__ == "__main__":
    sys.stdout.buffer.write(render(**json.load(sys.stdin.buffer)).encode())
