"""Small, server-bound administrative RPC. No paths, commands or raw client records on the wire."""
from __future__ import annotations

import fcntl
from pathlib import Path
import re
import time
from typing import Any

import az_approval
import az_audit
import az_identity
import az_nodes as nodes
import az_templates as templates

Record = dict[str, Any]
require = nodes.require
CLIENT = r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}"
SECTIONS = {"components": "Компоненты", "doctor": "Диагностика", "settings": "Настройки",
            "versions": "Обновления", "backups": "Резервные копии"}
WRITES = {"issue": "components", "repair": "components", "warp": "components", "backup": "archives",
          "dial": "components", "unmanage": "components"}


def archive_sets(root: Path) -> list[tuple[str, int]]:
    directory = root / "var/backups/az-hub"
    require(directory.resolve() == directory)
    return sorted((str(file.relative_to(directory)), file.stat().st_mtime_ns)
                  for base in (directory, directory / "scheduled") if not base.is_symlink()
                  for file in base.glob("set-*/restore.txt") if not file.parent.is_symlink()
                  and file.is_file() and not file.is_symlink())


def can_backup(root: Path) -> bool:
    return ((root / "opt/antizapret-awg/components.pyz").is_file()
            and (root / "root/antizapret/client.sh").is_file())


def write_backup(root: Path, lock: Any) -> None:
    import az_base_update
    require(root == Path("/"))
    az_base_update.backup(lock)


def available(root: Path) -> Record:
    import az_console
    import az_template_issue as issue
    options = az_console.protocols(root)
    return {key: spec for key, spec in (templates.BUILTINS | templates.saved(root)).items()
            if not issue.services(options, spec)[1]}


def settings(root: Path, section: str) -> Record:
    import az_bot_reader as reader
    if section == "components":
        import az_console
        items = list(dict.fromkeys(az_console.protocols(root).values()))
        features = reader.features(root)
        for key, title in (("page", "Страница подключения"), ("mtproxyl", "MTProxyL")):
            if features[key]:
                items.append(title)
        if features["openvpn"]:
            import az_openvpn_status
            items.extend(str(az_openvpn_status.snapshot(root)["text"]).splitlines())
        return dict(lines=items or ["Нет доступных компонентов"])
    if section == "settings":
        import az_warp
        features = reader.features(root)
        lines = ["Страница подключения · " + ("включена" if features["page"] else "выключена"),
                 "MTProxyL · " + ("под управлением" if features["mtproxyl_managed"] else "не подключён"),
                 "Своих шаблонов · " + str(len(templates.saved(root)))]
        reconnect = az_warp.status(root).get("reconnect")
        if reconnect in ("y", "n"):
            lines.append("Переподключение WARP при пересборке · " + ("вкл." if reconnect == "y" else "выкл."))
            return dict(lines=lines, reconnect=reconnect)
        return dict(lines=lines)
    if section == "versions":
        from az_diagnosis_operations import blocked
        return dict(base=(root / "root/antizapret/setup").is_file(),
                    lines=[*reader.versions(root)["text"].splitlines(),
                           "Обслуживание выполняется" if blocked(root) else "Нет незавершённых операций",
                           "Для установки откройте консоль выбранного VPS."])
    if section == "backups":
        rows = archive_sets(root)
        lines = [f"Комплектов с инструкцией · {len(rows)}"]
        if rows:
            latest = max(stamp for _, stamp in rows) / 1e9
            lines.append(time.strftime("Последний · %d.%m.%Y %H:%M UTC", time.gmtime(latest)))
        return dict(lines=lines + ["Восстановление выполняется в консоли этого VPS."], backup=can_backup(root))
    import az_diagnosis_repair as doctor
    result = doctor.services(root)
    return dict(lines=result["text"].splitlines(), repairs=[r["fix"] for r in result["options"]])


def detail(root: Path, key: str, client: str) -> Record:
    import az_clients as hub
    import az_registry_cards as cards
    require(re.fullmatch("[a-f0-9]{20}", key) and az_identity.checked(client))
    groups = hub.load(root / hub.STORE)
    card = cards.cards(hub.inspect(root), groups, only=key)[key]
    group = groups.get(key, {})
    require(az_identity.client_id(key, group) == client)
    limit = group.get("budget", {}).get("limit", 0)
    return dict(lines=sorted({cards.label(row) for row in card["profiles"]}),
                missing=card["missing"], limit=limit, shared=bool(card.get("shared")))


def writable(root: Path, actor: int, protection: str = "components") -> None:
    import az_diagnosis_operations as ops
    require(nodes.agent.journal(root)["phase"] in nodes.move.protocol.IDLE)
    if root == Path("/"):
        require(not ops.blocked(root) and not ops.exists(root, ops.FIX))
    if actor and protection in az_approval.enabled(az_approval.policy(root)):
        raise az_approval.ApprovalRequired("Для изменения откройте az-hub --nodes через SSH.")


def maintenance(root: Path, params: Record, actor: int, action: str) -> Record:
    """Only stock operations with their own locks. No file paths or passwords in either direction."""
    import az_warp
    require(action in ("backup", "warp") and params.keys() == {"value", "confirm"}
            and type(params["confirm"]) is str)
    value, proof = params["value"], params["confirm"]

    def authorize() -> None:
        writable(root, actor, WRITES[action])

    authorize()
    if action == "warp":
        require(value in ("y", "n"))
        stamp = az_warp.plan(root, value)
        if not proof:
            return dict(lines=[("Включить" if value == "y" else "Отключить") + " переподключение WARP?",
                               "Изменение подействует при следующей пересборке списков AntiZapret.",
                               "Переподключение может ненадолго прервать связь через WARP."], confirm=stamp)
        require(proof == stamp)
        with (az_audit.action(root, actor, "warp-reconnect") if actor else az_audit.console(root, "warp-reconnect")):
            az_warp.apply(root, value, proof, authorize)
        return dict(lines=["Настройка сохранена. Сейчас туннели не перезапускались."])

    require(value == "" and can_backup(root))

    def revision() -> str:
        return nodes.move.protocol.digest([az_identity.server_id(root), actor, archive_sets(root)])

    if not proof:
        return dict(lines=["Создать две зашифрованные копии на этом VPS?",
                           "AntiZapret, AZ Hub и инструкция останутся на выбранном сервере.",
                           "Используется пароль резервных копий VPS. Старые архивы сохранятся."], confirm=revision())
    with (root / "run/az-hub-components.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(proof == revision())
        authorize()
        with (az_audit.action(root, actor, "pair") if actor else az_audit.console(root, "pair")):
            write_backup(root, lock)
    return dict(lines=["Оба архива созданы и проверены. Сохраните комплект вне VPS через его консоль."])


def issue_client(root: Path, params: Record, actor: int) -> Record:
    import az_template_issue as issue
    require(params.keys() == {"name", "source", "revision", "confirm"} and re.fullmatch(CLIENT, params["name"]))
    key, name, stamp = params["source"], params["name"], params["confirm"]
    spec = available(root)[key]
    draft = templates.draft(key, spec)
    require(params["revision"] == draft["revision"] and type(stamp) is str)
    arg = templates.packed(dict(name=name, draft=draft))
    writable(root, actor)
    if not stamp:
        _, proof = issue.create(root, arg, "", None)
        return dict(confirm=proof)
    audit = az_audit.action(root, actor, "template-new") if actor else az_audit.console(root, "template-new")
    with audit as event:
        result = issue.create(root, arg, stamp, lambda: writable(root, actor))
        event.bind(result["id"])
    return dict(key=result["id"], client=result["client_id"])


def repair(root: Path, params: Record, actor: int) -> Record:
    import az_diagnosis_repair as doctor
    require(params.keys() == {"item", "confirm"} and params["item"] in doctor.UNITS)
    item = params["item"]

    def check() -> None:
        require(nodes.agent.journal(root)["phase"] in nodes.move.protocol.IDLE)
        if actor and "components" in az_approval.enabled(az_approval.policy(root)):
            raise az_approval.ApprovalRequired("Подтвердите изменение в консоли.")

    check()
    if not params["confirm"]:
        plan = doctor.preview(root, item)
        return dict(lines=plan["text"].splitlines(), confirm=plan["digest"])
    audit = az_audit.action(root, actor, "doctor_fix") if actor else az_audit.console(root, "doctor_fix")
    with audit:
        result = doctor.apply(root, item, params["confirm"], check)
        return dict(lines=result["text"].splitlines())


def respond(root: Path, body: Record) -> Record:
    require(body.keys() == {"server", "action", "actor", "params"}
            and body["server"] == az_identity.server_id(root) and not nodes.controller(root)
            and type(body["actor"]) is int and 0 <= body["actor"] < 2**52 and type(body["params"]) is dict)
    action, params = body["action"], body["params"]
    if action in SECTIONS and not params:
        result = settings(root, action)
        if action == "components":
            result["ingress"] = True
    elif action == "relay-ports" and not params:
        import az_relay
        result = az_relay.inventory(root)
    elif action == "ingress":
        import az_ingress
        try:
            result = az_ingress.managed(root, body["actor"], params)
        except az_ingress.Refused as exc:
            result = dict(lines=[str(exc)])
    elif action == "base-plan" and not params:
        import az_base_update
        _, lines = az_base_update.plan(root)
        result = dict(lines=lines)
    elif action in ("warp", "backup"):
        result = maintenance(root, params, body["actor"], action)
    elif action == "detail" and params.keys() == {"key", "client"}:
        result = detail(root, params["key"], params["client"])
    elif action == "templates" and not params:
        result = dict(items=available(root))
    elif action == "connections" and not params:
        import az_console
        result = dict(options=az_console.protocols(root))
    elif action == "issue":
        result = issue_client(root, params, body["actor"])
    elif action == "dial":
        from az_nodes_groups import publish
        result = publish(root, body["actor"], params)
    elif action == "unmanage":
        import az_nodes_join as join
        writable(root, body["actor"])
        require(params.keys() == {"tag", "controller"} and re.fullmatch(join.TAG, params["tag"]))
        record = join.agent(root, params["tag"])
        require(record["active"] and record["controller"] == params["controller"])
        result = dict(detached=True, clean=join.unlink_management(root, record, body["actor"]))
    elif action == "repair":
        result = repair(root, params, body["actor"])
    else:
        raise PermissionError
    return dict(server=body["server"], result=result)


def permitted(root: Path, data: Record, scope: nodes.Scope, server: str) -> bool:
    item = data["nodes"][server]
    return (scope.owner and server in scope.visible and not item["observe"] and not nodes.quarantined(root, server)
            and (server == data["local"] or nodes.managed(item)))


def verify(action: str, result: Record) -> None:
    # Never render an unbounded or terminal-controlling peer response.
    if action == "relay-ports":
        import az_relay
        az_relay.verify_inventory(result)
    if "lines" in result:
        require(type(result["lines"]) is list and len(result["lines"]) <= 64
                and all(type(s) is str and (not s or s.isprintable()) for s in result["lines"])
                and len("\n".join(result["lines"])) <= 2650)
    if action == "ingress":
        import az_ingress
        require("lines" in result and result.keys() <= {"lines", "choices", "confirm"}
                and not ("confirm" in result and "choices" in result))
        choices = result.get("choices", [])
        require(type(choices) is list and len(choices) <= 10)
        for pair in choices:
            require(type(pair) is list and len(pair) == 2 and type(pair[0]) is str and pair[0] in az_ingress.LABELS
                    and (pair[1] == az_ingress.LABELS[pair[0]] or pair == ["relay", az_ingress.EDIT]))
    if action == "templates":
        items = result["items"]
        require(type(items) is dict and len(items) <= templates.LIMIT + len(templates.BUILTINS))
        for key, spec in items.items():
            require(key in templates.BUILTINS or re.fullmatch("[0-9a-f]{16}", key))
            templates.validate(spec)
            require(key not in templates.BUILTINS or spec == templates.BUILTINS[key])
    if "confirm" in result:
        require(re.fullmatch("[a-f0-9]{16,64}", result["confirm"]))
    if action in ("warp", "backup", "repair", "base-plan"):
        require("lines" in result)
    if "reconnect" in result:
        require(action == "settings" and result["reconnect"] in ("y", "n"))
    if action == "issue" and "confirm" not in result:
        require(re.fullmatch("[0-9a-f]{20}", result["key"]) and az_identity.checked(result["client"], (4,)))
    if action == "detail":
        require(type(result["limit"]) is int and 0 <= result["limit"] < 2**96
                and type(result["missing"]) is int and 0 <= result["missing"] <= 100000)


def request(root: Path, data: Record, scope: nodes.Scope, server: str, action: str, **params: Any) -> Record:
    if (not permitted(root, data, scope, server) or nodes.load(root) != data
            or scope != nodes.scope(root, data, scope.actor)):
        raise PermissionError
    if action in WRITES and scope.actor and WRITES[action] in az_approval.enabled(az_approval.policy(root)):
        raise az_approval.ApprovalRequired("Включено подтверждение через SSH. Откройте az-hub --nodes в консоли.")
    if (action == "ingress" and params.get("mode") not in ("", "report", "ports") and scope.actor
            and "components" in az_approval.enabled(az_approval.policy(root))):
        raise az_approval.ApprovalRequired("Подтвердите изменение в консоли az-hub --nodes.")
    if scope.actor and server == data["local"] and action in ("backup", "warp", "repair") and root == Path("/"):
        raise az_approval.ApprovalRequired("Откройте этот раздел в главном меню местного бота.")
    body = dict(server=server, actor=scope.actor, action=action, params=params)
    if server == data["local"]:
        raw = respond(root, body)
    else:
        command = nodes.peer(root, server, data["nodes"][server]).command()
        with nodes.move.pipe.connection(command) as call:
            raw = call("manage", body=body)
    require(raw.keys() == {"server", "result"} and raw["server"] == server and type(raw["result"]) is dict)
    verify(action, raw["result"])
    return raw["result"]
