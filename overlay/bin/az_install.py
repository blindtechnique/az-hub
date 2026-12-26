"""Interactive AWG draft. az_install_plan validates and publishes the selected settings."""
from collections.abc import Collection
from functools import partial
import re
import subprocess
import sys

import az_prompt as ui
from az_install_checks import BROWSERS, LEVELS, TEMPLATES as CLI_TEMPLATES, domain, valid_port

VERSIONS = {"2": "2.0", "3": "3.1", "both": "2.0 и 3.1"}
TEMPLATES = ("авто", *CLI_TEMPLATES)
KEYS = ("version", "preset", "preset3", "template", "browser", "mtu", "host",
        "az", "vpn", "az3", "vpn3", "bot", "vless", "mtu3")
PORTS = {"az": "2.0 · AntiZapret", "vpn": "2.0 · Полный VPN",
         "az3": "3.1 · AntiZapret", "vpn3": "3.1 · Полный VPN"}


def edit_field(label, current, valid, error, *, auto=False):
    hint = "Введите минус для автовыбора." if auto else ""
    while True:
        value = ui.field(label, current, hint=hint)
        if auto and value == "-":
            value = ""
        if valid(value):
            return value
        print(error, file=sys.stderr)


def udp(number: str, others: Collection[str], reserved: Collection[str]) -> bool:
    if not number:
        return True
    if (not valid_port(number) or number in others or number in reserved):
        return False
    return not subprocess.check_output(["ss", "-Huan", "sport = :" + number], timeout=5).strip()


def wizard(version: str, previous: str, installed: str, bot: str, vless: str, reserved: str,
           az: str, vpn: str, az3: str, vpn3: str, preset3: str = "", template: str = "",
           template3: str = "", browser: str = "", trailers: str = "", cookies: str = "",
           mtu3: str = "") -> list[str]:
    ports = (az, vpn, az3, vpn3)
    if not version:
        version = ui.select_value("Версии AmneziaWG", VERSIONS, previous or "both",
                                  "2.0 использует модуль ядра. Для 3.1 нужны свежие приложения.",
                                  labels=tuple(VERSIONS.values()))
    if version not in VERSIONS:
        raise ValueError("Проверьте параметры AWG.")
    state = dict(version=version, preset="medium", preset3="" if version == "2" else preset3 or "medium",
                 template=template, browser=browser or "chrome", mtu="1320", mtu3=mtu3 or "1380", host="", bot=str(int(bot == "offer")),
                 vless=str(int(vless == "offer")), **dict(zip(PORTS, ports)))
    labels = {}
    if version != "3":
        labels["preset"] = "Профиль 2.0"
    if version != "2":
        labels["preset3"] = "Профиль 3.1"
    if version != "3" or not template3:
        labels["template"] = "Шаблон 2.0" if template3 else "Шаблон пакетов"
    labels["browser"] = "Браузер"
    if version != "3":
        labels["mtu"] = "MTU 2.0"
    if version != "2" and installed == "0":
        labels["mtu3"] = "MTU 3.1"
    labels["host"] = "Домен имитации"
    if installed == "0":
        for key, name in PORTS.items():
            if version == "both" or key.endswith("3") == (version == "3"):
                labels[key] = "UDP " + name
    if bot == "offer":
        labels["bot"] = "Telegram-бот"
    if vless == "offer":
        labels["vless"] = "Настроить VLESS после AWG"
    fixed = {key for key, value in zip(PORTS, ports) if value}
    fixed.update(key for key, value in (("mtu3", mtu3), ("preset3", preset3), ("template", template), ("browser", browser)) if value)
    pinned = [f"{labels.pop(k)} · {state[k]} · из CLI" for k in list(labels) if k in fixed]
    if version != "2":
        for name, value in (("Шаблон 3.1", template3), ("RandomTrailers", trailers), ("DisableCookies", cookies)):
            if value:
                pinned.append(f"{name} · {value} · из CLI")
    toggles = [i for i, key in enumerate(labels, 1) if key in ("bot", "vless")]
    active = 1
    while True:
        hint = ["AmneziaWG " + VERSIONS[version]]
        if version != "2" and installed == "1":
            hint.append("MTU 3.1 · сохранить прежнее значение")
        hint.extend(pinned)
        if installed == "1":
            hint.append("Порты сохраняются. Действующие конфиги потребуется выдать заново.")
        if bot == "existing":
            hint.append("Telegram-бот · сохранить действующие настройки")
        if vless == "existing":
            hint.append("VLESS · сохранить действующие настройки")
        if state["preset3"] in ("low", "router"):
            hint.append("В этом профиле 3.1 отключена защита заголовков.")
        rows = []
        for key, name in labels.items():
            value = state[key] or "авто"
            if key in ("bot", "vless"):
                value = "да" if value == "1" else "нет"
            rows.append(f"{name} · {value}")
        options = [*rows, "Проверить и продолжить"]
        colors = {len(options): "1;32"}
        instructions = f"Выберите параметр или {len(options)} для проверки."
        if toggles:
            instructions += " Пробел меняет да/нет."
            for i in toggles:
                colors[i] = "32" if state[list(labels)[i - 1]] == "1" else "33"
        selected = ui.menu("Параметры AWG", dict(enumerate(options, 1)),
                           "\n".join([*hint, instructions]), default=active, colors=colors,
                           toggles=toggles, exit_text="К компонентам" if vless != "skip" else "Отмена")
        if not selected:
            raise ui.Cancelled
        active = selected
        if selected == len(options):
            summary = [*hint, *rows, "Сбор статистики · включён"]
            if installed == "0":
                summary.append("При включении учёта OpenVPN возможен короткий разрыв подключений.")
            if state["bot"] == "1":
                summary.append("Перед установкой понадобятся токен и Telegram ID.")
            if state["vless"] == "1":
                summary.append("VLESS устанавливается следующим этапом с отдельным подтверждением.")
            if vless != "skip":
                summary.append("HTTPS и страница подключения настраиваются отдельно.")
            action = "Установить AWG"
            if installed == "0":
                action = "Проверить сервер"
                summary.append("Проверьте выбранные порты и подсети на следующем экране.")
                if any(not state[k] or int(state[k]) > 1000 for k in PORTS if k in labels or k in fixed):
                    summary.append("Некоторые операторы ограничивают UDP на высоких портах.")
            if ui.review("Проверка параметров AWG", summary, action, back="Изменить параметры"):
                return [state[key] for key in KEYS]
            continue
        key = list(labels)[selected - 1]
        old = state[key]
        try:
            if key in ("bot", "vless"):
                state[key] = "0" if old == "1" else "1"
            elif key in ("preset", "preset3"):
                state[key] = ui.select_value(labels[key], LEVELS, old,
                                             "Рекомендуем medium. В 3.1 профили router и low без защиты заголовков.")
            elif key == "template":
                item = ui.select_value("Шаблон пакетов", TEMPLATES, old or "авто",
                                       "Для первого подключения рекомендуем web. Для двух версий шаблон общий.")
                state[key] = "" if item == "авто" else item
            elif key == "browser":
                state[key] = ui.select_value("Профиль браузера", BROWSERS, old)
            elif key == "mtu3":
                item = ui.select_value("MTU 3.1", ("1380", "1320", "1280", "свой"), old,
                                       "Значение будет одинаковым на сервере и в новых конфигурациях 3.1.",
                                       labels=("1380 · стандарт AZ Hub", "1320 · уменьшенный",
                                               "1280 · рекомендуется для мобильных сетей", "Своё значение"))
                state[key] = item if item != "свой" else edit_field(
                    "MTU 3.1", old, lambda v: re.fullmatch(r"1[0-9]{3}", v) and 1280 <= int(v) <= 1420,
                    "Введите целое число от 1280 до 1420.")
            elif key == "mtu":
                item = ui.select_value("MTU 2.0", ("1320", "1420", "1280", "свой"), old,
                                       "Начните с 1320. Для мобильных сетей можно выбрать 1280.")
                state[key] = item if item != "свой" else edit_field(
                    "MTU", old, lambda v: re.fullmatch("[1-9][0-9]{2,3}", v) and 576 <= int(v) <= 1500,
                    "Введите целое число от 576 до 1500.")
            elif key == "host":
                state[key] = edit_field("Домен имитации пакетов", old, domain,
                                        "Укажите домен без схемы, пути и порта.", auto=True)
            else:
                others = {state[k] for k in PORTS if k != key}
                valid = partial(udp, others=others, reserved=reserved.split())
                state[key] = edit_field(labels[key], old, valid,
                                        "Нужен свободный UDP-порт от 1 до 65535 без повторов.", auto=True)
        except ui.Cancelled:
            continue


if __name__ == "__main__":
    try:
        # Fixed line protocol. No shell expressions, administrator IDs or credentials.
        print("\n".join(wizard(*sys.argv[1:])))
    except ui.Cancelled:
        sys.exit(3)
    except (KeyboardInterrupt, EOFError, ValueError, OSError, subprocess.SubprocessError):
        sys.exit("Проверьте ввод и доступность проверки портов. Установка AWG остановлена.")
