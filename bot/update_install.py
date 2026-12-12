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

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import hub_update as hub

LOCK = Path("/run/az-hub-components.lock")
BACKUPS = Path("/var/backups/az-hub")
BOT_UNIT = Path("/etc/systemd/system/awg-bot.service")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def command(*args, capture=False, **kwargs):
    result = sp.run(args, check=True, stdin=sp.DEVNULL, text=True,
                    stdout=sp.PIPE if capture else None, **kwargs)
    return (result.stdout or "").strip()


def verify_plan(plan):
    require(plan["target"] in hub.CHANNELS and re.fullmatch("[a-f0-9]{40}", plan["sha"]),
            "Неверная версия")
    current = hub.inventory(hub.DEST, plan["branch"])
    require(current["fingerprint"] == plan["fingerprint"], "Состав установки изменился")
    verify_admin(plan)
    require(BOT_UNIT.is_file(), "Нет установленной службы бота")
    if hub.STATE.exists() != hub.CURRENT.is_symlink():
        raise ValueError("Неполная установка VLESS")
    if hub.PAGE.exists() and page_configured() and not (hub.APP / "page_server.py").is_file():
        raise ValueError("Неполная установка страницы")
    command("systemctl", "is-active", "--quiet", "awg-bot")


def verify_admin(plan):
    text = (hub.DEST / "bot.env").read_text()
    matches = re.findall(r"""(?m)^AWG_BOT_ADMINS=(['"]?)([0-9, ]+)\1$""", text)
    require(len(matches) == 1, "Проверьте администраторов")
    ids = [int(x) for x in matches[0][1].split(",") if x.strip()]
    require(plan["actor"] in ids and (plan["branch"] == plan["target"] or plan["actor"] == ids[0]),
            "Права изменились")


def page_configured():
    return bool(json.loads(hub.PAGE.read_bytes()).get("base"))


def checkout(repo, plan):
    command("git", "clone", "--single-branch", "--no-tags", "--depth", "1",
            "--branch", plan["target"], hub.REPO, repo, timeout=180)
    require(command("git", "-C", repo, "rev-parse", "HEAD", capture=True) == plan["sha"],
            "Ветка изменилась, повторите проверку")
    require(command("git", "-C", repo, "branch", "--show-current", capture=True) == plan["target"],
            "Проект получен не из выбранной ветки")


def backup(repo):
    result = command("/usr/bin/python3", "-B", repo / "overlay/bin/az_backup.py", "bundle", capture=True)
    folder = Path(result.splitlines()[-1])
    require(folder.parent == BACKUPS and folder.name.startswith("set-") and not folder.is_symlink(),
            "Не найден комплект")
    guide = (folder / "restore.txt").read_text()
    archives = list(folder.glob("*.tar.gz"))
    require(len(archives) == 2, "Ожидаются два архива")
    require(sum(path.name.startswith("hub-") for path in archives) == 1, "Проверьте состав копии")
    for path in archives:
        with path.open("rb") as stream:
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
    command("/usr/local/bin/az-vless", "doctor", capture=True, timeout=120)


def update_vless(module, undo):
    old = hub.CURRENT.resolve(strict=True)
    require(hub.CURRENT.is_symlink() and old.parent == hub.CURRENT.parent and
            not hub.STATE.with_name("pending.json").exists(), "Проверьте установку VLESS")
    sha = hashlib.sha256((old / "xray").read_bytes()).hexdigest()
    require(sha in (module.disconnect.CLIENT, module.disconnect.BINARY),
            "Нестандартный Xray. Проверьте обновление через SSH")
    check_vless()
    if all((old / name).is_file() and (old / name).read_bytes() == (module.SRC / name).read_bytes()
           for name in module.FILES):
        return

    def revert():
        if hub.CURRENT.resolve() != old:
            vless_code(old, old / "xray", sha)
        check_vless()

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
        with changes(page, [*page.files(policy), page.POLICY], undo, policy["managed"]):
            page.deploy(policy)
    settings = page.page_style.read()
    if settings["public"]:
        policy = page.page_style.home_policy()
        site = settings["site"]
        require(site in page.page_style.SITES, "Проверьте шаблон главной")
        paths = {page.APP / site, *page.home_site.changes(page.page_style.HOME, None),
                 *page.guide_assets(), page.LOCATION, page.APP / "nginx.conf",
                 page.https.SITE, page.page_style.FRONT}
        with changes(page, paths, undo, policy.get("managed")):
            page.refresh_home(policy)


def management(repo, plan, work):
    # Commit last. Both native installers check the restarted bot inside
    # their own rollback scope. Do not perform fallible installs after this.
    if not hub.AWG.exists():
        command("bash", repo / "install.sh", "--page-tools", "--yes")
        return
    receipt = work / "awg.json"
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


class RecoveryError(RuntimeError):
    pass


def transaction(repo, work, plan, report, module, page):
    undo = []
    folder = None
    step = "backup"
    try:
        verify_plan(plan)
        report("backup")
        folder = backup(repo)
        verify_plan(plan)
        if hub.STATE.exists():
            step = "vless"
            report(step, folder)
            update_vless(module, undo)
        step = "web"
        report(step, folder)
        update_web(page, undo)
        if hub.STATE.exists():
            check_vless()
        verify_admin(plan)
        step = "tools"
        report(step, folder)
        management(repo, plan, work)
    except (Exception, SystemExit) as exc:
        print("Update failed", step, type(exc).__name__, flush=True)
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
                command("systemctl", "is-active", "--quiet", "awg-bot")
                if hub.STATE.exists():
                    check_vless()
                if hub.PAGE.exists() and page_configured():
                    command("systemctl", "is-active", "--quiet", page.SOCKET)
            except (OSError, sp.SubprocessError, ValueError):
                failed = True
        if failed:
            report("recovery_failed", folder, step)
            return 3
        if undo or step == "tools":
            report("rolled_back", folder, step)
            return 2
        report("aborted", folder, step)
        return 1
    report("ok", folder)
    return 0


def main(plan, status):
    def report(phase, folder=None, step=None):
        data = dict(phase=phase, time=int(time.time()), step=step, target=plan["target"], sha=plan["sha"])
        if folder:
            data["backup"] = str(folder)
        try:
            with tempfile.NamedTemporaryFile("w", dir=status.parent, delete=False) as f:
                json.dump(data, f)
            os.replace(f.name, status)
        except OSError:
            # Even a full status volume must not prevent a rollback.
            print("Status write failed", flush=True)

    try:
        with LOCK.open("a") as lock, tempfile.TemporaryDirectory(prefix="az-hub-update-") as tmp:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if sp.run(["systemctl", "is-active", "--quiet", "az-hub-component"]).returncode == 0:
                raise BlockingIOError
            work = Path(tmp)
            repo = work / "repo"
            verify_plan(plan)
            checkout(repo, plan)
            sys.path.insert(0, str(repo / "vless"))
            import manage
            import page_setup
            return transaction(repo, work, plan, report, manage, page_setup)
    except BlockingIOError:
        report("aborted", step="busy")
        return 1
    except (ValueError, KeyError, OSError, ImportError, sp.SubprocessError):
        report("aborted", step="checkout")
        return 1


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(json.loads(sys.argv[1]), Path(sys.argv[2])))
