"""Only the installed component bundle can plan and launch an additive install."""
import json
import os
from pathlib import Path
from typing import Any, Callable
import pwd
import re
import socket
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE/"bot" if (HERE/"bot").is_dir() else HERE.parents[1]/"bot"))
import hub_update
import telegram_store
import az_paths
import az_mtproxyl
import az_calls_linux
from az_approval import ApprovalRequired
from az_bot_limits import Authorize, ExpiredTicket, Outcome, confirmed, grant
from az_bot_reader import CODE, Payload, features, fields, serve_request, unique_fields

MAX_REQUEST = 4096
KINDS = {"awg2", "awg31", "vless", "page", "home"}
BASE = CODE
HEX = re.compile("[0-9a-f]{64}")


class Refused(ValueError):
    """Fixed operator-facing messages. Never return arbitrary subprocess output."""


def require(ok: object) -> None:
    if not ok:
        raise ValueError


def decode(raw: bytes) -> tuple[int, Payload]:
    require(0 < len(raw) <= MAX_REQUEST)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    require(type(data) is dict)
    actor = data.pop("actor")
    require(type(actor) is int and 0 < actor < 2**52)
    op = data["op"]
    if op == "plan":
        require(data.keys() == {"op","kind","value"} and data["kind"] in KINDS)
        value = data["value"]
        require(type(value) is str and len(value) <= 300 and (not value or value.isprintable()))
    elif op == "view":
        require(data.keys() == {"op","kind"} and data["kind"] in ("vless","2","3","31"))
    elif op == "ingress":
        import az_ingress
        require(data.keys() == {"op","mode","value","confirm"})
        az_ingress.validate(data["mode"], data["value"], data["confirm"])
    elif op == "doctor_fix":
        from az_diagnosis_repair import UNITS
        require(data.keys() == {"op", "fix", "confirm"})
        require(type(data["fix"]) is str and data["fix"] in UNITS)
        require(type(data["confirm"]) is str and (not data["confirm"] or HEX.fullmatch(data["confirm"])))
    elif op in ("mt_selfmask", "whatsapp"):
        require(data.keys() == {"op", "mode", "confirm"} and type(data["confirm"]) is str)
        modes = ("on", "off", "prepare") if op == "whatsapp" else ("on", "off")
        require(type(data["mode"]) is str and (data["mode"] in modes or not data["mode"] and not data["confirm"]))
        require(not data["confirm"] or HEX.fullmatch(data["confirm"]))
    elif op == "adopt_mtproxyl":
        require(data.keys() == {"op","confirm"} and type(data["confirm"]) is str)
        require(data["confirm"] == "" or HEX.fullmatch(data["confirm"]))
    elif op == "mtproxyl":
        require(data.keys() == {"op"})
    elif op == "mt_user":
        from az_mt_users import validate
        require(data.keys() == {"op", "key", "command", "user", "confirm"})
        validate(data["key"], data["command"], data["user"], data["confirm"])
    elif op == "start":
        require(data.keys() == {"op","confirm"} and type(data["confirm"]) is str and HEX.fullmatch(data["confirm"]))
    elif op == "home":
        require(data.keys() == {"op","enabled","confirm"} and type(data["enabled"]) is bool)
        require(type(data["confirm"]) is str and (data["confirm"] == "" or HEX.fullmatch(data["confirm"])))
    else:
        require(data == {"op":"status"})
    return actor, data


def manager(root: Path, actor: int) -> list[int]:
    """Check both the permanent owner and the exact generation of a delegation."""
    base = az_paths.data(root / BASE)
    epoch = grant(root, actor)
    ids = telegram_store.configured_ids(base)
    if not ids or actor not in ids:
        raise PermissionError
    if actor != ids[0]:
        path = base/".bot-superadmins.json"
        try:
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_size > 65536):
                raise PermissionError
            if actor not in hub_update.managers(base, ids[0], ids):
                raise PermissionError
            after = path.lstat()
        except OSError as exc:
            raise PermissionError from exc
        if ((info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size) !=
                (after.st_dev, after.st_ino, after.st_ctime_ns, after.st_size)):
            raise PermissionError
    if grant(root, actor) != epoch:
        raise PermissionError
    if actor != ids[0]:
        epoch.extend((info.st_ino, info.st_ctime_ns))
    return epoch


def invoke(root: Path, op: str, **args: object) -> Payload:
    bundle = root/BASE/"components.pyz"
    require(bundle.is_file() and not bundle.is_symlink())
    command = ["/usr/bin/python3", "-IB", str(bundle)]
    if op == "plan" and args.get("kind") in ("awg2", "awg31", "vless"):
        # nft list ruleset requires NET_ADMIN even for read-only NAT checks.
        # Keep the broker and every other preview capability-free. The bundle
        # only receives the validated plan on stdin and checks NAT again at apply.
        command = [
            "/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--pipe",
            "--property=CapabilityBoundingSet=CAP_NET_ADMIN",
            "--property=NoNewPrivileges=yes", "--property=PrivateTmp=yes",
            "--property=ProtectSystem=strict", "--property=ProtectHome=read-only",
            "--property=InaccessiblePaths=-/root/.ssh -/root/.gnupg -/root/.aws -/etc/shadow -/etc/gshadow",
            "--property=RestrictNamespaces=yes", "--property=PrivateDevices=yes",
            "--property=ProtectKernelModules=yes", "--property=ProtectKernelTunables=yes",
            "--property=ProtectControlGroups=yes", "--property=ProtectKernelLogs=yes",
            "--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6",
            "--property=UMask=0077", "--property=LimitCORE=0", "--property=RuntimeMaxSec=180",
            "--property=TasksMax=48", "--property=MemoryMax=384M", "--", *command,
        ]
    proc = subprocess.run(
        command,
        input=json.dumps(dict(op=op, **args)).encode(), check=True, capture_output=True,
        env={"PATH":"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
        timeout=195 if op == "plan" else 45)
    result = json.loads(proc.stdout, object_pairs_hook=unique_fields)
    require(type(result) is dict)
    if "error" in result:
        error = result["error"]
        if error in {
            "Проверьте номер порта.", "Для HTTPS нужен домен.", "Выберите другой порт HTTPS.",
            "Для REALITY и HTTPS нужны разные порты.", "Введите домен заглушки.",
            "Введите адрес входа и, при необходимости, два UDP-порта.",
            "Введите домен и, при необходимости, порт HTTPS.", "Нет A-записи домена.",
            "Введите адрес, порт REALITY и при необходимости порт HTTPS.",
            "Эта версия уже установлена", "Остались файлы этой версии. Перезапись запрещена.",
            "Проверьте свободные UDP-порты, подсети и файлы действующего AWG.",
            "Проверьте свободные порты.", "Проверьте DNS и настройки домена.",
            "Проверьте конфигурацию nginx и действующий HTTPS.", "Проверьте доступность цели REALITY.",
            "Выдача уже включена.", "Для внешнего nginx используйте мастер в CLI.",
            "Обнаружен существующий сайт. Для своего nginx используйте мастер в CLI.",
            "Установка уже выполняется.", "Настройки изменились. Откройте меню заново.",
            "Дождитесь восстановления AZ Hub. Проверьте результат обновления.",
        } or re.fullmatch(r"Занят TCP [0-9]{1,5}", error):
            raise Refused(error)
        raise Refused("Проверьте параметры и состояние компонента. Подробности доступны в консоли.")
    return result


def present(root: Path, kind: str) -> bool:
    state = features(root)
    if kind == "awg31":
        return state["parallel31"] or state["third_version"] == "3.1"
    return state[kind]


def home(root: Path, enabled: bool, saved: Any, check: Callable[[], None]) -> tuple[Payload, list[object]]:
    if not present(root, "home"):
        raise Refused("Сначала установите заглушку в разделе «Компоненты».")
    args = dict(key="public", value=enabled)
    info = invoke(root, "appearance", **args)
    stamp = [info["revision"], info["root"], info["managed"]]
    if saved:
        if stamp != saved:
            raise Refused("Настройки изменились. Откройте меню заново.")
        check()
        info = invoke(root, "appearance", **args, apply=True, revision=info["revision"])
    result = dict(settings={"public":info["settings"]["public"]}, managed=info["managed"], root=info["root"])
    return result, stamp


def view(root: Path, kind: str) -> Payload:
    state = features(root)
    if kind == "vless":
        require(state["vless"])
        cmd = ["/usr/local/bin/az-vless", "settings"]
    else:
        require(state[{"2":"awg2", "3":"third_version", "31":"parallel31"}[kind]])
        flags = {"2":[], "3":["--v3"], "31":["--v31"]}[kind]
        cmd = ["/usr/local/bin/awg-obfuscation", *flags, "--show"]
    proc = subprocess.run(cmd, check=True, timeout=15, stdin=subprocess.DEVNULL, capture_output=True,
                          env={"PATH":"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
    if kind != "vless":
        return dict(text=proc.stdout.decode()[:3500])
    # Settings are only for a manager opening the full settings screen. Never
    # expand the capability flags that every administrator uses for delivery.
    return vless_summary(json.loads(proc.stdout, object_pairs_hook=unique_fields))


def vless_summary(data: Payload) -> Payload:
    result = fields(data, "host port sni base xhttp_port primary tls_port shared_443 advertised_base "
                    "advertised_tls_port automatic_title sid_label old_ids reserve update_hours "
                    "public_key key_days next_keys sid_days next_rotation clients fingerprint "
                    "happ_fingerprint sniffing can_disable_reality")
    result["titles"] = fields(data["titles"], "az both current example")
    result["happ_flags"] = fields(data.get("happ_flags", {}), "az vpn")
    for key in ("old_ports", "old_sni"):
        items = data.get(key, [])
        require(type(items) is list and all(type(v) in (str,int) for v in items))
        result[key] = items
    return result


def mt_user(root: Path, actor: int, data: Payload, epoch: list[int],
            check: Callable[[], None]) -> Payload:
    import az_audit
    import az_mt_users as users

    key, command, user = data["key"], data["command"], data["user"]
    if command == "view":
        return users.perform(root, key, command, user, check)
    if command == "link":
        with az_audit.action(root, actor, "mt-link", key):
            from az_bot_outbound import assets
            result = users.perform(root, key, command, user, check)
            assets(root, actor, result, "mt")
            check()
            return result

    request = dict(action="mt-" + command, epoch=epoch, key=key, user=user)

    def perform(base: Path, intent: Payload, saved: Any, authorize: Authorize | None, directory: Path) -> Outcome:
        if not saved:
            plan = users.perform(base, key, command, user, check)
            return users.public_preview(plan), plan

        def approve() -> None:
            if authorize is None:
                raise PermissionError
            authorize()
            check()

        return users.perform(base, key, command, user, approve, saved["digest"])

    return confirmed(root, "components", actor, request, data["confirm"], perform)


def _mt_apply(raw: bytes, actor: int, token: str) -> Payload:
    # Only an existing manager with an outstanding ticket can start this short job.
    # The job itself checks the full request, consumes the ticket and checks
    # the current role and independent approval again at commit.
    import secrets
    manager(Path("/"), actor)
    ticket = Path("/run/az-hub/components") / str(actor)
    if not secrets.compare_digest(json.loads(az_mtproxyl._read(ticket, 16384))["ticket"], token):
        raise PermissionError
    # Atomic replacement of secrets.conf needs its parent. Keep the manager's
    # program and the Hub read-only. mkdir /run/mtproxyl.lock is its native lock.
    rules = (
        "CapabilityBoundingSet=", "NoNewPrivileges=yes", "PrivateTmp=yes", "PrivateDevices=yes",
        "ProtectSystem=strict", "ProtectHome=read-only", "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes", "ProtectControlGroups=yes", "ProtectKernelLogs=yes", "ProtectClock=yes",
        "SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @raw-io @reboot @swap",
        "SystemCallErrorNumber=EPERM",
        "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6", "RestrictNamespaces=yes",
        "IPAddressDeny=any", "IPAddressAllow=localhost", "LockPersonality=yes", "RestrictSUIDSGID=yes",
        "ReadWritePaths=/var/lib/az-hub/components /var/lib/az-hub-audit /opt/mtproxyl /run /run/az-hub/components",
        "ReadOnlyPaths=/opt/antizapret-awg -/opt/mtproxyl/engine -/opt/mtproxyl/.telemt_version -/opt/mtproxyl/lib "
        "-/opt/mtproxyl/mtproxyl.sh /opt/mtproxyl/settings.conf -/opt/mtproxyl/selfmask-manager.conf "
        "/opt/mtproxyl/version /run/az-hub -/run/systemd -/run/dbus -/run/az-hub-bot-ipc",
        "InaccessiblePaths=-/root/.ssh -/root/.gnupg -/root/.aws -/etc/shadow -/etc/gshadow",
        "UMask=0077", "LimitCORE=0", "TasksMax=32", "MemoryMax=192M", "RuntimeMaxSec=40",
    )
    result = subprocess.run(
        ["/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--pipe",
         *("--property=" + rule for rule in rules), "--", "/usr/bin/python3", "-IB",
         "/opt/antizapret-awg/az_bot_components.py", "--mt-confirm"],
        input=raw, check=True, capture_output=True, timeout=44,
        env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C.UTF-8"})
    payload = json.loads(result.stdout, object_pairs_hook=unique_fields)
    require(isinstance(payload, dict) and "link" not in payload)
    return dict(payload)


def _write_request(data: Payload) -> bool:
    return bool(data["op"] == "mt_user" and data["confirm"]
                and data["command"] in ("create", "disable", "enable", "delete"))


def _calls_job(raw: bytes, actor: int, data: Payload) -> Payload:
    """Only this installed worker reads the kernel inventory. Reauthorize in the job."""
    import secrets
    manager(Path("/"), actor)
    apply = bool(data["confirm"])
    prepare = data["mode"] == "prepare"
    driver = False
    if apply:
        path = Path("/run/az-hub/components") / str(actor)
        ticket = json.loads(az_mtproxyl._read(path, 16384))
        require(ticket["request"].get("action") == "whatsapp" and ticket["request"].get("mode") == data["mode"]
                and secrets.compare_digest(ticket["ticket"], data["confirm"]))
        driver = ticket["confirm"].get("driver") is True
        require(not (prepare and driver))
    rules = [
        "CapabilityBoundingSet=" if prepare else "CapabilityBoundingSet=CAP_NET_ADMIN" + (" CAP_SYS_MODULE" if driver else ""),
        "NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectSystem=strict", "ProtectHome=read-only",
        "ProtectControlGroups=yes",
        "ProtectKernelTunables=yes", "ProtectKernelLogs=yes", "RestrictNamespaces=yes",
        "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6", "IPAddressDeny=any",
        "ReadWritePaths=/run/az-hub /var/lib/az-hub/components /var/lib/az-hub-audit -/run/xtables.lock",
        "InaccessiblePaths=-/root/.ssh -/root/.gnupg -/root/.aws -/etc/shadow -/etc/gshadow",
        "ReadOnlyPaths=/opt/antizapret-awg", "LimitCORE=0", "UMask=0077",
        "TasksMax=48", "MemoryMax=384M", "RuntimeMaxSec=235s",
    ]
    if not driver:
        # modinfo needs read-only access to the stock module during preview.
        rules.append("SystemCallFilter=~@module")
    if prepare:
        rules.append("ProtectKernelModules=yes")
        if apply:
            rules.append("ReadWritePaths=/opt/az-hub-whatsapp")
    elif apply:
        rules.append("ReadWritePaths=/etc/systemd/system")
    proc = subprocess.run(
        ["/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--pipe",
         *("--property=" + rule for rule in rules), "--", "/usr/bin/python3", "-IB",
         "/opt/antizapret-awg/az_bot_components.py", "--whatsapp"],
        input=raw, check=True, capture_output=True, timeout=246, env={"PATH": "/usr/sbin:/usr/bin"})
    result = json.loads(proc.stdout, object_pairs_hook=unique_fields)
    require(isinstance(result, dict))
    return dict(result)


def broker(root: Path, raw: bytes) -> Payload:
    if root == Path("/"):
        actor, data = decode(raw)
        if data["op"] == "whatsapp":
            return _calls_job(raw, actor, data)
        if _write_request(data):
            return _mt_apply(raw, actor, data["confirm"])
    return reply(root, raw)


def respond(root: Path, raw: bytes) -> Payload:
    actor, data = decode(raw)
    epoch = manager(root, actor)
    op = data["op"]

    def check() -> None:
        if manager(root, actor) != epoch:
            raise PermissionError
        if op == "ingress" and (telegram_store.configured_ids(az_paths.data(root / BASE)) or [])[:1] != [actor]:
            raise PermissionError

    if op == "ingress":
        import az_ingress
        check()
        if data["mode"] in az_ingress.VIEWS:
            result = az_ingress.run(root, data["mode"], "", "")
            check()
            return result

    if op == "mt_user":
        result = mt_user(root, actor, data, epoch, check)
        check()
        return result
    if op == "mtproxyl":
        result = az_mtproxyl.status(root)
        check()
        return result
    if op == "whatsapp" and not data["mode"]:
        import az_calls
        result = az_calls.preview(root, "")
        check()
        return dict(text=result["text"], mode=result["mode"], addon=result["addon"])
    if op == "mt_selfmask" and not data["mode"]:
        import az_mt_selfmask as site
        result = site.menu(root)
        check()
        return result

    if op == "view":
        result = view(root, data["kind"])
        check()
        return result

    if op == "status":
        result = invoke(root, "status")
        check()
        require(result["state"] in ("running","idle","ok","error"))
        return dict(state=result["state"], message=result["message"][:1500])

    # The frontend only retains a one-use ticket. Canonical ports, digest and
    # issue time stay in the root-owned ticket, never supplied by Telegram.
    request = dict(action="install" if op != "home" else "home", epoch=epoch)
    if op == "ingress":
        request.update(action=op, mode=data["mode"], value=data["value"])
    elif op == "home":
        request["enabled"] = data["enabled"]
    elif op == "adopt_mtproxyl":
        request["action"] = op
    elif op == "doctor_fix":
        from az_diagnosis_repair import UNITS
        request.update(action=op, arg=UNITS[data["fix"]])
    elif op in ("mt_selfmask", "whatsapp"):
        request.update(action=op, mode=data["mode"])

    def perform(root: Path, intent: Payload, saved: Any, authorize: Authorize | None, directory: Path) -> Outcome:
        def approve() -> None:
            if authorize is None:
                raise PermissionError
            authorize()
            check()

        if op == "ingress":
            import az_ingress
            if saved:
                return az_ingress.run(root, data["mode"], data["value"], saved["digest"], approve)
            plan = az_ingress.run(root, data["mode"], data["value"], "")
            check()
            text = "\n".join(plan["lines"])
            return dict(lines=plan["lines"]), dict(text=text, digest=plan["confirm"])
        if op == "doctor_fix":
            import az_diagnosis_repair as repair
            try:
                if saved:
                    return repair.apply(root, data["fix"], saved["digest"], approve)
                proposal = repair.preview(root, data["fix"])
                check()
                return dict(text=proposal["text"], **({"finish": True} if proposal.get("finish") else {})), proposal
            except repair.Refused as exc:
                raise Refused(str(exc)) from None
        if op == "whatsapp":
            import az_calls
            if saved:
                return az_calls.apply(root, data["mode"], saved["digest"], approve)
            proposed = az_calls.preview(root, data["mode"])
            check()
            return dict(text=proposed["text"]), proposed
        if op == "mt_selfmask":
            import az_mt_selfmask as site
            if saved:
                return site.apply(root, data["mode"], saved["digest"], approve)
            site_plan = site.preview(root, data["mode"])
            check()
            return dict(text=site_plan["text"]), site_plan
        if op == "adopt_mtproxyl":
            if saved:
                return az_mtproxyl.adopt(root, saved["digest"], approve)
            preview, digest = az_mtproxyl.plan(root)
            check()
            return preview, dict(digest=digest, text=preview["text"])
        if op == "home":
            result, stamp = home(root, data["enabled"], saved, approve)
            check()
            return result if saved else (result, stamp)
        source = saved or data
        kind = source["kind"]
        if present(root, kind):
            raise Refused("Компонент уже установлен. Откройте список заново.")
        plan = invoke(root, "plan", kind=kind, value=source["value"])
        require(plan["kind"] == kind and HEX.fullmatch(plan["digest"]))
        canonical = dict(kind=kind, value=plan["value"], digest=plan["digest"])
        check()
        if not saved:
            return dict(text=plan["text"]), dict(canonical, issued=int(time.time()))
        if any(saved[k] != v for k,v in canonical.items()):
            raise Refused("План изменился. Откройте его заново.")
        approve()
        from az_job_limits import delegation
        result = invoke(root, "start", issued=saved["issued"], role=delegation(actor, epoch), **canonical)
        require(re.fullmatch("[a-f0-9]{20}",result["job"]))
        return dict(started=True)

    try:
        result = confirmed(root, "components", actor, request, data.get("confirm",""), perform)
    except FileNotFoundError as exc:
        if (op == "ingress" and data.get("confirm")
                and exc.filename == str(root / "run/az-hub/components" / str(actor))):
            raise Refused("План уже использован или устарел. Откройте настройки заново.") from None
        raise
    except ExpiredTicket:
        if op == "ingress":
            raise Refused("План устарел. Откройте настройки заново.") from None
        if op != "doctor_fix":
            raise
        raise Refused("Время подтверждения истекло. Откройте новый план исправления.") from None
    except ApprovalRequired:
        if op != "doctor_fix":
            raise
        raise Refused("Нужно подтверждение в консоли. Откройте новый план и подтвердите его через SSH.") from None
    check()
    return result


def reply(root: Path, raw: bytes) -> Payload:
    import az_ingress
    try:
        return respond(root, raw)
    except (Refused, az_ingress.Refused, az_mtproxyl.Refused, az_calls_linux.Refused) as exc:
        return dict(error="validation", message=str(exc))


def serve(conn: socket.socket, uid: int, root: Path = Path("/")) -> None:
    serve_request(conn, uid, root, broker, MAX_REQUEST)


if __name__ == "__main__":
    if sys.argv[1:] == ["--whatsapp"]:
        content = sys.stdin.buffer.read(MAX_REQUEST + 1)
        require(os.geteuid() == 0 and decode(content)[1]["op"] == "whatsapp")
        print(json.dumps(reply(Path("/"), content)))
        sys.exit()
    if sys.argv[1:] == ["--mt-confirm"]:
        content = sys.stdin.buffer.read(MAX_REQUEST + 1)
        require(os.geteuid() == 0 and _write_request(decode(content)[1]))
        print(json.dumps(reply(Path("/"), content)))
        sys.exit()
    with socket.socket(fileno=0) as accepted:
        serve(accepted, pwd.getpwnam("az-hub-bot").pw_uid)
