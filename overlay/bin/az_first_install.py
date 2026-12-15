"""Checkpoint the first AWG install between allocation and publication of install-state.env."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

import az_prompt
import host_guard

ETC = Path("/etc/amnezia/amneziawg")
DEST = Path("/opt/antizapret-awg")
CHECKPOINT = ETC / ".az-hub-first.json"
SERVICES = ETC / "services.env"
FIELDS = ("PRESET", "TEMPLATE", "PRESET3", "TEMPLATE3", "FP", "BOT_INSTALL",
          "BOT_TOKEN", "BOT_ADMINS", "MTU", "HOST", "VER")
VERSIONS = {"2": "2.0", "3": "3.1", "both": "2.0 и 3.1"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def answers(text):
    # This file will be sourced by install.sh. Only accept its literal assignments.
    rows = text.splitlines()
    values = {}
    require(len(rows) == len(FIELDS), "Неполный набор параметров AWG")
    for field, row in zip(FIELDS, rows):
        m = re.fullmatch("AWG_" + field + r"='([a-zA-Z0-9.,_-]*)'", row)
        require(m, "Проверьте сохранённые параметры AWG")
        values[field] = m[1]
    require(not values["BOT_TOKEN"] and values["VER"] in VERSIONS and
            values["BOT_INSTALL"] in ("0", "1") and values["MTU"].isdigit(), "Ошибка параметров AWG")
    return values


def allocation(text):
    # sync_dns may legitimately adjust VPN*_DNS when publishing services.env.
    return hashlib.sha256("\n".join(line for line in text.splitlines()
                                    if not re.match(r"VPN3?_DNS(?:_AUTO)?=", line)).encode()).hexdigest()


def save(draft, candidate, cookies, follow, before):
    text = draft.read_text()
    answers(text)
    require(not SERVICES.exists(), "AWG уже установлен")
    data = dict(state=text, allocation=allocation(candidate.read_text()), cookies=cookies,
                follow=follow, before=before)
    with tempfile.NamedTemporaryFile(dir=ETC, mode="w", delete=False) as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, CHECKPOINT)
    directory = os.open(ETC, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def read():
    st = CHECKPOINT.lstat()
    require(stat.S_ISREG(st.st_mode) and not st.st_mode & 0o077 and st.st_uid == os.geteuid(),
            "Проверьте владельца и права файла продолжения установки")
    data = json.loads(CHECKPOINT.read_text())
    require(data["cookies"] in ("", "on", "off", "omit") and data["follow"] in ("", "0", "1"),
            "Повреждён план установки")
    answers(data["state"])
    require(not SERVICES.is_symlink() and allocation(SERVICES.read_text()) == data["allocation"],
            "Состав AWG или порты изменились. Автоматическое продолжение остановлено.")
    return data


def check(data):
    config = dict(line.split("=", 1) for line in SERVICES.read_text().splitlines() if "=" in line)
    require(config.get("MODE") == "parallel", "Режим AWG изменился")
    host_guard.check_dropins()
    details = []
    used = {int(k.rsplit(":", 1)[1]) for k in host_guard.listeners() if k.startswith("udp ")}
    for suffix in ("", "3"):
        if config["LAYER" + (suffix or "2")] != "1":
            continue
        for key in ("AZ", "VPN"):
            prefix = key + suffix
            name, port = config[prefix + "_IFACE"], int(config[prefix + "_PORT"])
            path = ETC / (name + ".conf")
            require(not path.is_symlink(), "Проверьте файл " + name)
            if path.exists():
                raw = path.read_text()
                require("[Peer]" not in raw and re.search(r"(?m)^ListenPort\s*=\s*" + str(port) + "$", raw),
                        "Изменён профиль или появились клиенты " + name)
                keys = re.findall(r"(?m)^PrivateKey[ \t]*=[ \t]*(\S+)$", raw)
                require(len(keys) == 1 and len(base64.b64decode(keys[0], validate=True)) == 32,
                        "Повреждён ключ интерфейса " + name)
                if suffix and not (ETC / "obfuscation3.env").exists():
                    require("__AWG3_OBFUSCATION__" in raw, "Проверьте прежний профиль 3.1")
            unit = ("awg3@" if suffix else "awg-quick@") + name + ".service"
            if port in used or Path("/sys/class/net", name).exists():
                require(path.is_file() and unit in host_guard.services() and Path("/sys/class/net", name).exists(),
                        f"Интерфейс {name} или UDP {port} занят")
            details.append(f"{name} · UDP {port}")
    require(not any((DEST / "clients").glob("*/*-am.conf")), "В AWG появились клиентские конфиги")
    return details


def resume(target):
    data = read()
    state = answers(data["state"])
    details = [f"AmneziaWG {VERSIONS[state['VER']]} · первая установка прервана", *check(data),
               "Порты и созданные ключи сохранятся. Службы AWG могут перезапуститься.",
               "Возможен короткий перерыв связи при настройке DNS и OpenVPN."]
    if state["BOT_INSTALL"] == "1":
        details.append("Telegram-бот · без сохранённого токена понадобится повторный ввод.")
    if data["follow"] == "1":
        details.append("После AWG откроется мастер VLESS.")
    if az_prompt.interactive():
        approved = az_prompt.review("Продолжить установку AWG", details, "Продолжить установку")
    else:
        print("\n".join(details), file=sys.stderr)
        approved = az_prompt.confirm("Продолжить установку AWG?")
    if not approved:
        return 3
    target.write_text(data["state"])
    print(data["cookies"] + ":" + data["follow"])
    return 0


if __name__ == "__main__":
    try:
        action, *args = sys.argv[1:]
        if action == "save":
            save(Path(args[0]), Path(args[1]), args[2], args[3], json.load(sys.stdin))
        elif action == "resume":
            sys.exit(resume(Path(args[0])))
        elif action == "check":
            check(read())
        elif action == "verify":
            host_guard.verify(read()["before"])
        else:
            sys.exit(2)
    except (OSError, EOFError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"Проверка прерванной установки AWG не пройдена. {exc}")
