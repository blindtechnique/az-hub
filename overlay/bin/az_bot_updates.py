"""Root-only AZ Hub update broker. No Telegram token or frontend-supplied installer."""
import base64
import fcntl
import json
import os
from pathlib import Path
from typing import Any, TextIO
import pwd
import re
import secrets
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from az_bot_components import BASE, manager, require
from az_bot_limits import Authorize, Outcome, confirmed
from az_bot_reader import Payload, features, serve_request, unique_fields
import az_paths
import bot_updates as updates
import hub_update as hub
import telegram_store as store

MAX_REQUEST = 1024
PENDING = ".isolated-update-results.json"
OPS = {"base-release", "base-seen", "base-alerts", "base-plan", "base-apply", "base-status", "menu", "apply", "result", "upstream", "alerts", "pending", "ack", "release", "seen", "channels"}
ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
       "GIT_TERMINAL_PROMPT": "0"}


def decode(raw: bytes) -> tuple[int, str, str, str]:
    require(0 < len(raw) <= MAX_REQUEST)
    data = json.loads(raw.decode(), object_pairs_hook=unique_fields)
    require(type(data) is dict and data.keys() == {"actor", "op", "value", "token"})
    uid, op, value, token = (data[k] for k in ("actor", "op", "value", "token"))
    require(type(uid) is int and 0 < uid < 2**52 and type(op) is str and op in OPS)
    require(type(value) is str and type(token) is str)
    if op in ("menu", "apply"):
        require(value in hub.CHANNELS or (op == "menu" and not value))
    elif op in ("alerts", "base-alerts"):
        require(value in ("on", "off", ""))
    else:
        require(not value)
    if op in ("apply", "base-apply", "ack", "seen", "base-seen"):
        require(re.fullmatch("[0-9a-f]{64}", token))
    else:
        require(not token)
    return uid, op, value, token


def run(cmd: list[str], timeout: int = 60) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, capture_output=True, env=ENV, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    return proc.returncode, proc.stdout.strip(), ""


def active(unit: str) -> bool:
    return run(["systemctl", "is-active", unit], 10)[1] in ("active", "activating")


def source(base: Path) -> tuple[str, str]:
    # Only the root-owned installation can choose the source. Never execute an
    # environment file, and never send the bot token to git or the installer.
    urls = re.findall(r"(?m)^AWG_INSTALL_SH_URL=(.*)$", (az_paths.data(base)/"bot.env").read_text())
    require(len(urls) <= 1)
    url = urls[0].strip().strip("'\"") if urls else updates.INSTALL_SH_URL
    require(url.startswith("https://") and not url.startswith("https://raw.githubusercontent.com/blindtechnique/az-awg2/"))
    fallback = url[len(updates.OFFICIAL):-len("/install.sh")] if url.startswith(updates.OFFICIAL) else ""
    branch = hub.channel(base, fallback)
    require(branch in hub.CHANNELS and not updates.legacy_update_source())
    return branch, url


def candidate(base: Path, uid: int, target: str) -> tuple[Payload, Payload | None]:
    branch, url = source(base)
    target = target or branch
    # A configured mirror is not an alias for the official upstream.
    if not url.startswith(updates.OFFICIAL):
        require(target == branch)
        local = hub.inventory(base, branch)
        return dict(branch=branch, mirror=True), dict(actor=uid, branch=branch, target=branch,
                    mirror=url, fingerprint=local["fingerprint"])
    try:
        info, heads, _ = hub.discover(base, branch, run, target)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, hub.HTTPException, subprocess.SubprocessError):
        return dict(branch=branch), None
    require(info["branch"] == branch)
    sha = heads.get(target)
    if not sha:
        return dict(branch=branch), None
    require(re.fullmatch("[0-9a-f]{40}", sha))
    view = dict(branch=branch, data=[info, {target: sha}, {}])
    if info.get("blocker") or (target == "main" and info.get("stable") not in ("update", "switch")):
        return view, None
    plan = dict(actor=uid, branch=branch, target=target, sha=sha,
                fingerprint=info["fingerprint"], display=info["available"])
    return view, plan


def validate_plan(root: Path, plan: Payload, epoch: list[int]) -> None:
    base = root/BASE
    require(manager(root, plan["actor"]) == epoch)
    branch, url = source(base)
    require(branch == plan["branch"] and plan["target"] in hub.CHANNELS)
    require(plan["fingerprint"] == hub.inventory(base, branch)["fingerprint"])
    if "mirror" in plan:
        require(url == plan["mirror"] and not url.startswith(updates.OFFICIAL) and plan["target"] == branch)
    else:
        require(url.startswith(updates.OFFICIAL) and re.fullmatch("[0-9a-f]{40}", plan["sha"]))
    # Inventory may wait for I/O. Both the socket and detached job validate here.
    require(manager(root, plan["actor"]) == epoch)


def start(root: Path, plan: Payload, epoch: list[int], authorize: Authorize) -> str:
    if active(updates.UPDATE_UNIT):
        return "Обновление уже выполняется. Откройте результат через несколько минут."
    if (updates.RECOVERY/"pending.json").exists():
        return "Предыдущее обновление не завершено. Откройте «Результат обновления»."
    validate_plan(root, plan, epoch)
    authorize()
    # Pass a single-use path, not URLs or operator credentials in the unit command line.
    folder = root/"run/az-hub/update-jobs"
    folder.mkdir(mode=0o700, exist_ok=True)
    require(not folder.is_symlink() and folder.stat().st_uid == os.geteuid() and not folder.stat().st_mode & 0o077)
    key = secrets.token_hex(32)
    store.write_json(folder/key, dict(plan=plan, epoch=epoch, until=time.monotonic()+60))
    rc, _, _ = run(["systemd-run", "--quiet", "--collect", "--unit="+updates.UPDATE_UNIT,
                    "-p", "Type=exec", *hub.job_properties("update"),
                    "--", "/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "--execute", key], 30)
    if rc:
        (folder/key).unlink(missing_ok=True)
        return "Запуск не подтверждён. Проверьте результат перед повтором."
    return "⏳ Обновление запущено. Бот может перезапуститься. Итог придёт отдельным сообщением."


def execute(root: Path, key: str) -> int:
    require(re.fullmatch("[a-f0-9]{64}", key))
    path = root/"run/az-hub/update-jobs"/key
    job = store.read_json(path)
    path.unlink()
    # Only the detached installer needs the log. The socket unit has a
    # read-only /var/log, including when this is the first update.
    fd = os.open(root/updates.UPDATE_LOG.lstrip("/"), os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.dup2(fd, 1)
        os.dup2(fd, 2)
    finally:
        if fd > 2:
            os.close(fd)
    plan = job["plan"]
    try:
        require(job["until"] > time.monotonic())
        validate_plan(root, plan, job["epoch"])
    except (OSError, KeyError, ValueError):
        updates.save_update(dict(phase="aborted", step="checkout"))
        return 1
    base = az_paths.data(root / BASE)
    ids = store.configured_ids(base)
    recipients = hub.managers(base, ids[0], ids)
    updates.save_update(dict(phase="starting"))
    try:
        os.environ.clear()
        os.environ.update(ENV)
        if "mirror" in plan:
            updates.INSTALL_SH_URL = plan["mirror"]
        else:
            bound = dict(plan, epoch=job["epoch"])
            os.environ["AZ_HUB_UPDATE_PLAN"] = base64.urlsafe_b64encode(json.dumps(bound).encode()).decode()

        def authorize() -> None:
            require(manager(root, plan["actor"]) == job["epoch"])

        rc = updates.run_update(authorize=authorize)
    except (OSError, ValueError, subprocess.SubprocessError):
        rc = 1
    data = updates.read_update()
    if updates.FINAL_CODES.get(str(data.get("phase"))) != rc:
        data["phase"] = "unknown"
        rc = 1
    updates.save_update(data)
    # The unprivileged process delivers the result, also after a polling restart.
    # The installer may have migrated state or rolled that migration back.
    base = az_paths.data(root / BASE)
    ids = store.configured_ids(base) or []
    recipients &= hub.managers(base, ids[0], ids) if ids else set()
    with lock(root):
        store.write_json(base/PENDING, {str(uid): dict(token=secrets.token_hex(32), data=data,
                         epoch=manager(root, uid)) for uid in recipients})
    return rc


def lock(root: Path) -> TextIO:
    handle = (root/"run/az-hub/update-notices.lock").open("a")
    fcntl.flock(handle, fcntl.LOCK_EX)
    return handle


def finish_legacy_update(root: Path) -> None:
    """Under the notice lock, consume the last result from the pre-migration worker."""
    code = root / BASE
    state = az_paths.data(code)
    if not az_paths.late_receipt(code, state):
        return
    current = state / az_paths.BOT_RECEIPT
    legacy = code / az_paths.BOT_RECEIPT
    progress = store.read_json(current)
    result = store.read_json(legacy)
    # Do not let a leftover success mask a later, incomplete or unrelated operation.
    rev = hub.read(code / ".layer-rev")
    if (progress.get("phase") != "tools" or result.get("phase") != "ok"
            or not re.fullmatch("[a-f0-9]{12,40}", rev)
            or not re.fullmatch("[a-f0-9]{40}", str(progress.get("sha", "")))
            or not progress["sha"].startswith(rev)
            or progress.get("target") not in hub.CHANNELS or progress["target"] != hub.channel(code, "")
            or not re.fullmatch(r"/var/backups/az-hub/set-[a-zA-Z0-9-]+", str(progress.get("backup", "")))
            or any(progress.get(k) != result.get(k) for k in ("sha", "backup", "target", "display"))
            or type(result.get("time")) is not int or type(progress.get("time")) is not int
            or result["time"] < progress["time"] or (root/"var/lib/az-hub/update/pending.json").exists()
            or active(updates.UPDATE_UNIT)):
        return
    # The old broker re-reads bot.env from the now empty location and queues no
    # recipients. Only notify unchanged managers, using the current grant epoch.
    stamp = legacy.lstat().st_ctime_ns
    ids = store.configured_ids(state) or []
    items = store.read_json(state/PENDING)
    for uid in hub.managers(state, ids[0], ids) if ids else ():
        try:
            epoch = manager(root, uid)
        except PermissionError:
            continue
        if epoch[2] <= stamp and (uid == ids[0] or epoch[-1] <= stamp):
            items.setdefault(str(uid), dict(token=secrets.token_hex(32), data=result, epoch=epoch))
    if store.read_json(current) != progress:
        return
    if items:
        store.write_json(state/PENDING, items)
    store.write_json(current, result)


def base_notices(root: Path, uid: int, op: str, value: str, token: str, epoch: list[int]) -> Payload:
    """Observe upstream separately from AZ Hub's locally reviewed transition."""
    import az_base_update as upgrade
    import az_setup_runner as upstream
    require(not features(root)["standalone"])
    base = az_paths.data(root / BASE)
    path = store.alert_path(base, uid)
    if op == "base-release":
        initial = store.alerts(base, uid)
        if not initial.get("base_enabled", True):
            return {}
        ready = upgrade.NEW if upgrade.plan(root)[0] else ""
        try:
            head, changed = upstream.code_change(initial.get("base_head", ""))
        except (OSError, KeyError, TypeError, ValueError, RecursionError, subprocess.SubprocessError):
            head, changed = initial.get("base_head", ""), False
    with lock(root):
        require(manager(root, uid) == epoch)
        prefs = store.alerts(base, uid)
        if op == "base-alerts":
            if value:
                prefs["base_enabled"] = value == "on"
                prefs.pop("base_delivery", None)
                store.write_json(path, prefs)
            return dict(enabled=prefs.get("base_enabled", True))
        if op == "base-seen":
            item = prefs.pop("base_delivery", {})
            require(bool(item) and item["epoch"] == epoch and item["token"] == token
                    and prefs.get("base_enabled", True))
            store.write_json(path, dict(prefs, base_head=item["head"], base_ready=item["ready"]))
            return {}
        if prefs != initial:
            return {}
        # Baseline the first successful upstream check. A reviewed update
        # can become applicable even while upstream is unreachable or unchanged.
        lines = []
        if changed and head != upgrade.NEW:
            lines.append(f"Изменился код AntiZapret на GitHub · {head[:12]}. "
                         "Эта ревизия не проверена для установки через AZ Hub.")
        if ready and ready != prefs.get("base_ready"):
            lines.append(f"Доступно проверенное обновление AntiZapret · {ready[:12]}.")
        if not lines:
            if (prefs.get("base_head"), prefs.get("base_ready")) != (head, ready):
                store.write_json(path, dict(prefs, base_head=head, base_ready=ready))
            return {}
        item = dict(head=head, ready=ready, epoch=epoch, token=secrets.token_hex(32))
        store.write_json(path, dict(prefs, base_delivery=item))
        return dict(text="🔔 " + "\n".join(lines), ready=bool(ready), token=item["token"])


def notices(root: Path, uid: int, op: str, value: str, token: str, epoch: list[int]) -> Payload:
    base = az_paths.data(root / BASE)
    if op == "release":
        initial = store.alerts(base, uid)
        if not initial.get("enabled"):
            return {}
        latest = hub.latest_main_release()
        if not latest:
            return {}
    with lock(root):
        require(manager(root, uid) == epoch)
        if op in ("pending", "ack"):
            finish_legacy_update(root)
            items = store.read_json(base/PENDING)
            # Drop deliveries invalidated by an ACL change even if the removed
            # account never connects again.
            for recipient in list(items):
                try:
                    valid = manager(root, int(recipient)) == items[recipient]["epoch"]
                except PermissionError:
                    valid = False
                if not valid:
                    del items[recipient]
            if not items:
                (base/PENDING).unlink(missing_ok=True)
                return {}
            item = items.get(str(uid))
            if not item or item.get("epoch") != epoch:
                return {}
            if op == "pending":
                return dict(text=updates.update_text(item["data"], active), token=item["token"])
            require(secrets.compare_digest(token, item["token"]))
            del items[str(uid)]
            if items:
                store.write_json(base/PENDING, items)
            else:
                (base/PENDING).unlink(missing_ok=True)
            return {}
        path = store.alert_path(base, uid)
        prefs = store.alerts(base, uid)
        if op == "alerts":
            if value:
                prefs["enabled"] = value == "on"
                prefs.pop("delivery", None)
                store.write_json(path, prefs)
            return dict(enabled=bool(prefs.get("enabled")))
        if op == "seen":
            delivery = prefs.pop("delivery", {})
            require(bool(delivery))
            require(delivery["token"] == token and delivery["epoch"] == epoch and prefs["enabled"])
            store.write_json(path, dict(prefs, last=delivery["tag"]))
            return {}
        if prefs != initial:
            return {}
        tag, sha = latest
        prev = prefs.get("last")
        if prev and tuple(map(int, tag[1:].split("."))) <= tuple(map(int, prev[1:].split("."))):
            return {}
        rev = hub.read(hub.revision_file(root / BASE))
        if not prev or (re.fullmatch("[0-9a-f]{7,40}", rev) and sha.startswith(rev)):
            store.write_json(path, dict(prefs, last=tag))
            return {}
        delivery = dict(token=secrets.token_hex(32), tag=tag, epoch=epoch)
        store.write_json(path, dict(prefs, delivery=delivery))
        return dict(tag=tag, token=delivery["token"])


def respond(root: Path, raw: bytes) -> Payload:
    uid, op, value, token = decode(raw)
    epoch = manager(root, uid)
    base = root/BASE
    if op in ("menu", "apply"):
        def handle(
            root: Path, request: Payload, saved: Any, authorize: Authorize | None, directory: Path,
        ) -> Outcome:
            if not saved:
                view, plan = candidate(base, uid, value)
                view["alerts"] = bool(store.alerts(az_paths.data(base), uid).get("enabled"))
                return dict(view, actionable=bool(plan)), dict(plan=plan)
            if authorize is None:
                raise PermissionError
            authorize()
            require(saved["plan"] and manager(root, uid) == epoch)
            return dict(text=start(root, saved["plan"], epoch, authorize))
        branch, _ = source(base)
        result = confirmed(root, "update-plans", uid, dict(epoch=epoch, target=value or branch), token, handle, ttl=180)
        if op == "menu" and not result.pop("actionable"):
            result.pop("confirm", None)
    elif op == "channels":
        branch, url = source(base)
        require(url.startswith(updates.OFFICIAL))
        result = dict(branch=branch)
    elif op in ("base-plan", "base-apply", "base-status"):
        import az_base_update as upgrade
        require(not features(root)["standalone"])
        if op == "base-status":
            result = dict(text=upgrade.status(root))
        else:
            def base_action(
                root: Path, request: Payload, saved: Any, authorize: Authorize | None, directory: Path,
            ) -> Outcome:
                stamp, lines = upgrade.plan(root)
                if not authorize:
                    return dict(text="\n".join(lines), available=bool(stamp)), dict(stamp=stamp, revision=upgrade.NEW)
                authorize()
                require(stamp and saved["stamp"] == stamp and manager(root, uid) == epoch)
                rc = upgrade.launch(stamp, uid, upgrade.digest(json.dumps(epoch).encode()))
                return dict(text="Обновление AntiZapret запущено." if not rc else
                            "Запуск не подтверждён. Проверьте результат.")
            result = confirmed(root, "base-plans", uid, dict(epoch=epoch), token, base_action)
            if op == "base-plan" and not result.pop("available"):
                result.pop("confirm", None)
    elif op == "upstream":
        require(not features(root)["standalone"])
        try:
            rc, out, _ = updates.check_versions(run, "/usr/bin/python3", str(base/"az_setup_runner.py"), True)
            payload = json.loads(out) if rc == 0 else {}
        except (ValueError, OSError, subprocess.SubprocessError):
            payload = {}
        result = dict(text=updates.versions_text(payload, True))
    elif op == "result":
        with lock(root):
            finish_legacy_update(root)
        result = dict(text=updates.result_text(active))
    else:
        from contextlib import nullcontext
        import az_audit
        with az_audit.action(root, uid, "notifications") if op in ("alerts", "base-alerts") and value else nullcontext():
            handler = base_notices if op.startswith("base-") else notices
            result = handler(root, uid, op, value, token, epoch)
    require(manager(root, uid) == epoch)
    if op in ("release", "pending", "base-release") and result:
        import az_bot_outbound as outbound
        import telegram_policy
        outbound.issue(root, uid, "update", [("", telegram_policy.update_delivery(op, result))])
    return result


if __name__ == "__main__":
    if sys.argv[1:2] == ["--execute"] and len(sys.argv) == 3:
        sys.exit(execute(Path("/"), sys.argv[2]))
    with socket.socket(fileno=0) as accepted:
        serve_request(accepted, pwd.getpwnam("az-hub-bot").pw_uid, Path("/"), respond, MAX_REQUEST)
