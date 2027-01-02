"""Receiver-local disaster workflow. Available over the console even if the controller was lost."""
from __future__ import annotations

import os
from pathlib import Path
import ssl
import subprocess
import time

import az_audit
import az_console as ui
import az_move as agent
import az_nodes as nodes
import az_nodes_monitor as monitor
import az_recovery as recovery
import az_recovery_control as control


def enroll(root: Path) -> None:
    source = input("  ID защищаемого VPS · Enter для отмены › ").strip()
    if not source:
        return
    public = input("  Открытый ключ независимой стороны · Ed25519, 64 знака hex › ").strip()
    ip = input("  Выделенный IPv4 или список имя=IPv4 через запятую › ").strip()
    if not ui.approve("Принимать зашифрованные аварийные копии", [
            "Основной VPS · " + source, "Адрес · " + ip, "Открытый ключ · " + public,
            "Сверьте ключ отдельно. Закрытая часть должна оставаться вне обоих VPS.",
            "До восстановления потребуется изолировать прежний узел и перевести адрес на резерв.",
            "Для подключения карточки откройте её план на управляющем VPS."]):
        return
    monitor.prepare(root)
    with nodes.exclusive(root), agent.locked(root), az_audit.console(root, "nodes-config"):
        recovery.setup(root, source, public, ip)
    print("Приём настроен. Подключите аварийную копию в плане подготовленного резерва.")


def local(root: Path) -> None:
    if not os.path.lexists(root / recovery.TRUST):
        enroll(root)
        return
    cfg = recovery.trust(root)
    rows = []
    labels = {"active": "восстановлена · сменить основной VPS после возврата", "sealed": "сохранена", "activating": "нужна сверка",
              "blocked": "заблокирована", "revoked": "отозвана"}
    for path in sorted(recovery.folder(root).glob("*.sealed")):
        row = recovery.public(recovery.load(root, cfg, path.stem))
        rows.append(row)
    if not rows:
        print("Приём настроен. Пока нет копий. Включите их на управляющем VPS.")
        return
    choices = [f'{r["key"][:8]} · {labels[r["phase"]]} · ' +
               time.strftime("%d.%m %H:%M UTC", time.gmtime(r["captured"])) for r in rows]
    pos = ui.choose("Аварийный резерв", choices, f'Основной VPS · {cfg["source"]}\nАдрес · {cfg["ip"]}')
    if not pos:
        return
    selected = rows[pos - 1]
    client = selected["route"]["client"]
    if selected["phase"] == "active":
        plan = recovery.replacement(root)
        if ui.approve("Доверять новому основному VPS", [
                "Прежний ID · " + plan["old"], "Новый ID из квитанции возврата · " + plan["new"],
                "Сверьте новый ID на основном VPS. Прежний ID останется изолированным.",
                "Адреса и ключ независимой стороны сохранятся. Прежняя копия останется в архиве.",
                "Затем назначьте резерв и подтвердите создание новой копии на управляющем VPS."]):
            with nodes.exclusive(root), agent.locked(root), az_audit.console(root, "nodes-config"):
                recovery.rearm(root, plan["confirm"])
            print("Основной ID обновлён. Для защиты карточки нужна новая копия.")
        return
    if selected["phase"] not in ("sealed", "activating"):
        print("Восстановление из этой копии недоступно.")
        return
    if selected["phase"] == "sealed":
        action = ui.choose("Аварийная копия", ["Проверить восстановление", "Отозвать копию"], choices[pos - 1])
        if not action:
            return
        if action == 2:
            if ui.approve("Отозвать аварийную копию", [
                    "Зашифрованные данные этой карточки будут удалены из резерва.",
                    "Прежние подтверждения утратят силу. Доступ на основном VPS не изменится."]):
                with nodes.exclusive(root), agent.locked(root), az_audit.console(root, "card-protect", selected["key"]):
                    result = recovery.retire(root, client, selected["generation"], deleted=True)
                    if client in control.jobs(root):
                        control.record(root, result, result["route"])
                print("Копия отозвана.")
            return
    with agent.locked(root):
        value = recovery.load(root, cfg, client)
        nodes.require(recovery.public(value) == selected)
        path = recovery.folder(root) / ("request-" + client + ".json")
        nodes.write_private(path, recovery.challenge(cfg, value))
    print("Запрос для независимой сверки · " + str(path))
    print("Поместите подписанное подтверждение с правами 0600 в " + str(recovery.proof_path(root, client)))
    if not recovery.proof_path(root, client).is_file() and selected["phase"] == "sealed":
        print("Откройте копию повторно после проверки изоляции, итогового состояния и адреса.")
        return
    with agent.locked(root):
        plan = recovery.request(root, "dr-plan", client=client)
    nodes.require(plan["generation"] == selected["generation"])
    deadline = time.monotonic() + 120
    if ui.approve("Восстановить на этом VPS", control.describe(plan)):
        with nodes.exclusive(root), agent.locked(root), az_audit.console(root, "card-recover", plan["key"]):
            nodes.require(time.monotonic() < deadline)
            result = recovery.promote(root, client, plan["confirm"])
            if client in control.jobs(root):
                control.record(root, result, result["route"])
        print("Восстановление завершено. Старый VPS оставьте изолированным.")


def network(root: Path) -> None:
    from az_recovery_network import config, configure, listeners, local as settings

    before = settings(root)
    enable = True
    try:
        if before:
            cfg = before
            mode = ui.choose("Плавающий IP и кэш AWG", ["Проверить и восстановить правила", "Отключить"],
                             f'{cfg["iface"]} · {cfg["ip"]} · UDP {cfg["port"]}')
            if not mode:
                return
            enable = mode == 1
        else:
            choices = list(listeners().items())
            if not choices:
                print("Нет активных интерфейсов AWG для AntiZapret.")
                return
            mode = ui.choose("Интерфейс резерва", [f"{i} · UDP {p}" for i, p in choices],
                             "Выберите одинаковый интерфейс на обоих VPS.")
            if not mode:
                return
            iface, port = choices[mode - 1]
            ip = input("  Выделенный плавающий IPv4 · Enter для отмены › ").strip()
            if not ip:
                return
            cfg = config(iface, port, ip)
        if ui.approve("Включить правила AWG" if enable else "Отключить правила AWG", [
                f'{cfg["iface"]} · {cfg["ip"]} · UDP {cfg["port"]}',
                "IP должен переноситься отдельно. AZ Hub не назначает его и не меняет DNS.",
                "При включении на обоих VPS проверьте совместимость AntiZapret и VLESS." if enable else
                "Отключение на одном из VPS может помешать обновлению копий.",
                "Ответы AWG вернутся с плавающего IP. Использованные адреса Fake IP попадут в копию на срок до 5 минут."
                if enable else "Временные маршруты исчезнут. Обновите защиту карточек на управляющем VPS."]):
            with nodes.exclusive(root), agent.locked(root), az_audit.console(root, "nodes-config"):
                nodes.require(settings(root) == before)
                configure(root, cfg, enable)
            print("Правила AWG включены." if enable else "Правила AWG отключены.")
    except agent.Conflict as exc:
        print(str(exc))
    except (OSError, subprocess.SubprocessError):
        print("Проверьте AWG, порт и правила резерва в Докторе.")


def run(root: Path) -> None:
    try:
        local(root)
    except agent.Conflict as exc:
        print(str(exc))
    except ImportError:
        print("Для аварийных копий установите python3-cryptography.")
    except ssl.SSLError:
        print("Проверьте сертификат и имя сервера HTTPS.")
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        print("Проверьте права файлов, состояние копии, DNS и адрес. Прежний сервер оставьте изолированным.")
