"""One owner-confirmed checkout, with native AWG, VLESS and web rollback boundaries."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time
from types import SimpleNamespace

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import hub_update as hub
import update_recovery as recovery

LOCK = recovery.LOCK
BACKUPS = Path("/var/backups/az-hub")
BOT_UNIT = Path("/etc/systemd/system/awg-bot.service")
lock_fd = None


class ConsolePlan(dict):
    """Only the local root entry point constructs this type. Bot JSON is always a plain dict."""


def bot_expected(plan):
    return not isinstance(plan, ConsolePlan) or plan["bot"]


class Undo(list):
    journal = None


def require(ok, message):
    if not ok:
        raise ValueError(message)


def command(*args, capture=False, **kwargs):
    # A surviving child must finish before the watchdog can take our lock.
    if lock_fd is not None:
        kwargs["pass_fds"] = (lock_fd,)
    if capture:
        kwargs["stdout"] = sp.PIPE
    result = sp.run(args, check=True, stdin=sp.DEVNULL, text=True, **kwargs)
    return (result.stdout or "").strip()


class PageUnavailable(ValueError):
    """The existing page service must work before the update starts."""


def verify_plan(plan):
    require(not os.path.lexists(recovery.ROOT.parent / "components/whatsapp-pending.json"),
            "Сначала завершите откат компонента «Звонки WhatsApp». Дождитесь автоматического восстановления. Если оно не завершилось, проверьте службы и выполните по SSH python3 -IB /opt/antizapret-awg/az_calls.py --recover. Не удаляйте журнал отката.")
    require(plan["target"] in hub.CHANNELS and re.fullmatch("[a-f0-9]{40}", plan["sha"]),
            "Неверная версия")
    current = hub.inventory(hub.DEST, plan["branch"])
    require(current["fingerprint"] == plan["fingerprint"], "Состав установки изменился")
    if plan.get("switch_tag"):
        reason = hub.switch_blocker(hub.DEST, plan["switch_tag"])
        require(not reason, reason)
    verify_admin(plan)
    require(BOT_UNIT.is_file() == bot_expected(plan), "Изменилась установка бота")
    if hub.STATE.exists() != hub.CURRENT.is_symlink():
        raise ValueError("Неполная установка VLESS")
    if hub.PAGE.exists() and page_configured():
        if not (hub.APP / "page_server.py").is_file():
            raise PageUnavailable("Неполная установка страницы")
        # Disabled issuance can still serve existing links. Check the same
        # prerequisites as update_web before touching VLESS or arming rollback.
        try:
            for mode in ("is-active", "is-enabled"):
                command("systemctl", mode, "--quiet", recovery.SOCKET)
        except (OSError, sp.SubprocessError) as exc:
            raise PageUnavailable("Проверьте службу страницы") from exc
    if bot_expected(plan):
        command("systemctl", "is-active", "--quiet", "awg-bot")


def verify_admin(plan):
    if isinstance(plan, ConsolePlan):
        require(os.geteuid() == 0 and BOT_UNIT.is_file() == plan["bot"], "Проверьте права и установку бота")
        return
    if "epoch" in plan:
        # The isolated broker validated the delegation before spawning us.
        # Check again under the update lock, including after checkout/backup.
        if __name__ == "__main__" and str(hub.DEST) not in sys.path:
            sys.path.insert(0, str(hub.DEST))
        from az_bot_components import manager
        require(manager(hub.DEST.parent.parent, plan["actor"]) == plan["epoch"], "Права изменились")
        return
    text = (hub.state_dir(hub.DEST) / "bot.env").read_text()
    matches = re.findall(r"""(?m)^AWG_BOT_ADMINS=(['"]?)([0-9, ]+)\1$""", text)
    require(len(matches) == 1, "Проверьте администраторов")
    ids = [int(x) for x in matches[0][1].split(",") if x.strip()]
    require(ids and plan["actor"] in hub.managers(hub.DEST, ids[0], ids),
            "Права изменились")


def page_configured():
    return bool(json.loads(hub.PAGE.read_bytes()).get("base"))


def checkout(repo, plan):
    ref = plan["target"]
    if ref == "main":
        current = hub.inventory(hub.DEST, plan["branch"])
        ref, expected, status = hub.stable_target(current["rev"], switching=plan["branch"] != "main")
        require(status in ("update", "switch") and expected == plan["sha"],
                "Релиз изменился, повторите проверку")
        if status == "switch":
            # Use the verified tag, never the display string from the UI.
            plan["switch_tag"] = ref
    command("git", "clone", "--single-branch", "--no-tags", "--depth", "1",
            "--branch", ref, hub.REPO, repo, timeout=180)
    require(command("git", "-C", repo, "rev-parse", "HEAD", capture=True) == plan["sha"],
            "Ревизия изменилась, повторите проверку")
    if plan["target"] == "main":
        hub.verify_release(repo, ref)
        # The installer records the update channel from the checked-out branch.
        command("git", "-C", repo, "checkout", "-b", "main")
    require(command("git", "-C", repo, "branch", "--show-current", capture=True) == plan["target"],
            "Проект получен не из выбранной ветки")


def backup(repo):
    # Prefer the installed writer when switching to an older channel.
    writer = repo / "overlay/bin/az_backup.py"
    if "--for-update" in writer.read_text():
        cmd = ("-B", writer)
    else:
        cmd = ("-IB", hub.DEST / "components.pyz", "hub-backup")
    result = command("/usr/bin/python3", *cmd, "bundle", "--for-update", capture=True)
    folder = Path(result.splitlines()[-1])
    require(folder.parent == BACKUPS and folder.name.startswith("set-") and not folder.is_symlink(),
            "Не найден комплект")
    guide = (folder / "restore.txt").read_text()
    archives = list(folder.glob("*.tar.gz.enc"))
    require(not any(folder.glob("*.tar.gz")), "Обнаружена незашифрованная копия")
    require(len(archives) == 2, "Ожидаются два архива")
    require(sum(path.name.startswith("hub-") for path in archives) == 1, "Проверьте состав копии")
    for path in archives:
        require(not path.is_symlink() and path.is_file(), "Проверьте файл архива")
        with path.open("rb") as stream:
            require(stream.read(10) == b"AWG-ENC-1\n", "Неизвестный формат копии")
            stream.seek(0)
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        kind = "hub" if path.name.startswith("hub-") else "stock"
        require(f"AZH1 {kind} {digest} 1 {path.name}" in guide.splitlines(), "Проверка комплекта не прошла")
    return folder


def vless_code(release, binary, sha):
    # Use the same binary on both sides. The module rebuilds from *current*
    # state under its normal lock so revocations and usage are never rewound.
    command("/usr/bin/python3", "-B", release / "manage.py", "update",
            "--xray", binary,
            "--sha256", sha)


def check_vless():
    recovery.check_vless(command)


def vless_site_change(module):
    # The previous release cannot recognise future managed nginx templates.
    # Record only the exact transition approved by the target renderer.
    state = json.loads(hub.STATE.read_bytes())
    if not state.get("tls_port"):
        return {}
    site = module.subscription_port
    original, updated = site.transport(state)
    if original == updated:
        return {}
    previous = recovery.read(site.SITE)
    require(previous and previous[0] == original, "Сайт nginx изменился во время проверки")
    return {str(site.SITE): recovery.file_change(previous, (updated, 0o644))}


def update_vless(module, undo):
    old = hub.CURRENT.resolve(strict=True)
    pending = hub.STATE.with_name("pending.json")
    require(hub.CURRENT.is_symlink() and old.parent == hub.CURRENT.parent and
            not pending.exists(), "Проверьте установку VLESS")
    sha = hashlib.sha256((old / "xray").read_bytes()).hexdigest()
    require(sha in (module.disconnect.CLIENT, module.disconnect.BINARY),
            "Нестандартный Xray. Проверьте обновление через SSH")
    # Older downgrade targets do not ship the VPN_DNS=2 migration.
    if (module.SRC / "update_preflight.py").is_file():
        import update_preflight
        update_preflight.preflight(check_vless, command, old)
    else:
        check_vless()
    if all((old / name).is_file() and (old / name).read_bytes() == (module.SRC / name).read_bytes()
           for name in module.FILES):
        return

    site_files = vless_site_change(module)
    desired = {name: recovery.digest((module.SRC / name).read_bytes()) for name in module.FILES}
    desired["xray"] = sha
    saved = dict(old=str(old), files=recovery.release(old), new=desired)

    def revert():
        _, restored = recovery.vless_rollback_plan(saved, hub.CURRENT)
        if site_files:
            recovery.restore_files(dict(files=site_files, managed=True))
        # A killed writer may already have stopped listeners and persisted
        # pending.json before swapping the current symlink.
        if not restored or pending.exists():
            vless_code(old, old / "xray", sha)
        check_vless()

    if journal := getattr(undo, "journal", None):
        journal.save(vless=saved,
                     files={**journal.data["files"], **site_files},
                     managed=bool(site_files) or journal.data["managed"])
    undo.append(revert)
    vless_code(module.SRC, old / "xray", sha)
    check_vless()


def snapshot(paths):
    result = {}
    for path in paths:
        require(not path.is_symlink() and (not path.exists() or path.is_file()), "Проверьте файлы страницы")
        result[path] = (path.read_bytes(), path.stat().st_mode & 0o777) if path.exists() else None
    return result


@contextmanager
def changes(page, paths, undo, managed):
    before = snapshot(paths)

    def restore():
        current = snapshot(changed)
        require(current == changed, "Во время обновления файлы сайта изменены вручную")
        for path in reversed(changed):
            if before[path] is None:
                path.unlink(missing_ok=True)
            else:
                page.management.replace(path, *before[path])
        if changed:
            command("systemctl", "daemon-reload")
            if managed:
                command("nginx", "-t")
                command("systemctl", "reload", "nginx")

    try:
        yield
    finally:
        changed = {path: data for path, data in snapshot(before).items() if data != before[path]}
        if changed:
            undo.append(restore)


def update_web(page, undo):
    policy = page.config()
    if policy.get("base") and (page.APP / "page_server.py").is_file():
        # A disabled issuer can still serve old links. Never flip enabled.
        for mode in ("is-active", "is-enabled"):
            command("systemctl", mode, "--quiet", page.SOCKET)
        desired = page.files(policy)
        desired[page.POLICY] = (page.encode(policy), 0o600)
        if undo.journal:
            undo.journal.stage_files(desired, policy["managed"], page=True)
        with changes(page, desired, undo, policy["managed"]):
            page.deploy(policy)
    settings = page.page_style.read()
    if settings["public"]:
        policy = page.page_style.home_policy()
        site = settings["site"]
        require(site in page.page_style.SITES, "Проверьте шаблон главной")
        if undo.journal:
            content = page.page_style.landing(settings)
            assets = page.managed_guide(policy) if policy.get("managed") else page.guide_assets()
            assets.update(page.home_site.changes(page.page_style.HOME, content))
            assets[page.APP / site] = content
            undo.journal.stage_files({p: None if b is None else (b, 0o644)
                                      for p, b in assets.items()}, policy.get("managed"))
        paths = {page.APP / site, *page.home_site.changes(page.page_style.HOME, None),
                 *page.guide_assets(), page.LOCATION, page.APP / "nginx.conf",
                 page.https.SITE, page.page_style.FRONT}
        if policy.get("managed"):
            paths.update(page.managed_http(policy["base"]))
        with changes(page, paths, undo, policy.get("managed")):
            page.refresh_home(policy)


def management(repo, plan, work, journal=None, page=None):
    # Commit last. Both native installers check the restarted bot inside
    # their own rollback scope. Do not perform fallible installs after this.
    if not hub.AWG.exists():
        if not journal:
            command("bash", repo / "install.sh", "--page-tools", "--yes")
            return
        # Use the same installer as --page-tools, including when switching to
        # an older channel whose management module predates the journal.
        tools = page.management
        deploy = tools.deploy

        def guarded(files, start, existing):
            require(existing == bot_expected(plan) and not start, "Изменились настройки бота")
            # Only links created by deploy may be removed again. The stats
            # database itself must never be restored from an old snapshot.
            links = {str(tools.BIN / name): str(tools.DEST / target)
                     for name, target in (("awg-doctor", "awg-doctor.sh"), ("az-hub", "az_schedule.py"))
                     if not os.path.lexists(tools.BIN / name)}
            journal.stage_files(files, standalone=True, links=links, timer=tools.state(tools.TIMER))
            return deploy(files, start, existing)

        tools.deploy = guarded
        try:
            return tools.install(SimpleNamespace(page_tools=True, plan=False, yes=True, bot=False))
        finally:
            tools.deploy = deploy
    receipt = Path(journal.data["receipt"]) if journal else work / "awg.json"
    try:
        command("bash", repo / "install.sh", "--safe-update",
                env=dict(os.environ, AWG_UPDATE_RESULT=str(receipt), AWG_REPO_BRANCH=plan["target"]))
    except sp.CalledProcessError as exc:
        try:
            result = json.loads(hub.read(receipt) or "{}")
        except (ValueError, OSError) as error:
            raise RecoveryError("Проверьте журнал AWG") from error
        if exc.returncode == 2 and result.get("phase") == "rolled_back":
            raise ValueError("AWG восстановлен") from exc
        if exc.returncode < 0 or exc.returncode == 3 or result.get("phase") in ("updating", "checking", "recovering", "recovery_failed"):
            raise RecoveryError("Проверьте восстановление AWG") from exc
        raise
    # A missing optional receipt after commit must not undo the installation.
    try:
        result = json.loads(hub.read(receipt) or "{}")
    except (ValueError, OSError):
        return None
    if isinstance(result, dict) and result.get("phase") == "ok" and result.get("step") == "speed":
        return "speed"


class RecoveryError(RuntimeError):
    pass


def transaction(repo, work, plan, report, module, page, status=None):
    undo = Undo()
    folder = None
    step = "backup"
    try:
        verify_plan(plan)
        report("backup")
        folder = backup(repo)
        verify_plan(plan)
        if status is not None:
            undo.journal = recovery.Journal.arm(plan, status, folder, hub.AWG.exists(), bot=bot_expected(plan))
        if hub.STATE.exists():
            step = "vless"
            if undo.journal:
                undo.journal.save(step=step, has_vless=True)
            report(step, folder)
            update_vless(module, undo)
            verify_admin(plan)
        step = "web"
        if undo.journal:
            undo.journal.save(step=step)
        report(step, folder)
        update_web(page, undo)
        if hub.STATE.exists():
            check_vless()
        verify_admin(plan)
        step = "tools"
        if undo.journal:
            undo.journal.save(step=step)
        report(step, folder)
        warning = management(repo, plan, work, undo.journal, page)
    except (Exception, SystemExit) as exc:
        if isinstance(exc, PageUnavailable):
            step = "page_check"
        print("Update failed", step, type(exc).__name__, flush=True)
        if undo.journal and step == "tools" and undo.journal.data["awg"]:
            # A killed native worker may have left an installer child and a
            # live AWG journal, or committed just before losing its receipt.
            if (recovery.AWG / "pending.json").exists() or recovery.committed(undo.journal.data):
                report("recovering", folder, step)
                return 3
        failed = isinstance(exc, RecoveryError)
        if undo:
            report("recovering", folder, step)
        for restore in reversed(undo):
            try:
                restore()
            except (Exception, SystemExit) as error:
                print("Rollback failed", type(error).__name__, flush=True)
                failed = True
        if undo or step == "tools":
            try:
                if bot_expected(plan):
                    command("systemctl", "is-active", "--quiet", "awg-bot")
                if hub.STATE.exists():
                    check_vless()
                if hub.PAGE.exists() and page_configured():
                    command("systemctl", "is-active", "--quiet", page.SOCKET)
            except (OSError, sp.SubprocessError, ValueError):
                failed = True
        if failed:
            report("recovery_failed", folder, step)
            if undo.journal:
                recovery.atomic(recovery.ROOT / "manual", b"1")
            return 3
        if undo.journal:
            undo.journal.finish()
        if undo or step == "tools":
            report("rolled_back", folder, step)
            return 2
        report("aborted", folder, step)
        return 1
    if undo.journal:
        undo.journal.save(committed=True)
    if warning == "speed":
        report("ok", folder, "speed")
    else:
        report("ok", folder)
    if undo.journal:
        undo.journal.finish()
    # The native installers defer collection while our rollback is armed.
    cleaner = repo / "overlay/bin/az_bot_envs.py"
    if undo.journal and cleaner.is_file() and (hub.DEST / "bot-envs/.verified.json").is_file():
        try:
            sp.run([sys.executable, "-IB", cleaner], timeout=30, check=True)
        except (OSError, sp.SubprocessError):
            print("Очистка bot-envs отложена", file=sys.stderr)
    return 0


def main(plan, status):
    global lock_fd
    def report(phase, folder=None, step=None):
        data = dict(phase=phase, time=int(time.time()), step=step, target=plan["target"], sha=plan["sha"],
                    display=plan.get("display"))
        if folder:
            data["backup"] = str(folder)
        try:
            target = recovery.status_path(status)
            if target is None:
                return
            with tempfile.NamedTemporaryFile("w", dir=target.parent, delete=False) as f:
                json.dump(data, f)
            os.replace(f.name, target)
        except OSError:
            # Even a full status volume must not prevent a rollback.
            print("Status write failed", flush=True)

    try:
        with LOCK.open("a") as lock, tempfile.TemporaryDirectory(prefix="az-hub-update-") as tmp:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            lock_fd = lock.fileno()
            if (recovery.pending() or (recovery.AWG / "pending.json").exists()
                    or Path("/var/lib/az-hub-base-update/pending.json").exists()):
                report("recovery_failed")
                return 3
            if sp.run(["systemctl", "is-active", "--quiet", "az-hub-component"]).returncode == 0:
                raise BlockingIOError
            if isinstance(plan, ConsolePlan):
                report("checkout")
            work = Path(tmp)
            repo = work / "repo"
            verify_plan(plan)
            checkout(repo, plan)
            sys.path.insert(0, str(repo / "vless"))
            import manage
            import page_setup
            return transaction(repo, work, plan, report, manage, page_setup, status)
    except PageUnavailable:
        report("aborted", step="page_check")
        return 1
    except BlockingIOError:
        report("aborted", step="busy")
        return 1
    except (ValueError, KeyError, OSError, ImportError, sp.SubprocessError):
        if recovery.pending():
            report("recovery_failed")
            return 3
        report("aborted", step="checkout")
        return 1
    finally:
        lock_fd = None


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(json.loads(sys.argv[1]), Path(sys.argv[2])))
