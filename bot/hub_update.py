"""Read the installed AZ Hub inventory and resolve a specific official Git revision."""
from datetime import datetime, timezone
from functools import lru_cache
from http.client import HTTPException
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.request

REPO = "https://github.com/blindtechnique/az-hub.git"
CHANNELS = ("main", "alpha")
DEST = Path("/opt/antizapret-awg")
AWG = Path("/etc/amnezia/amneziawg/services.env")
STATE = Path("/etc/antizapret-vless/state.json")
CURRENT = Path("/opt/antizapret-vless/current")
PAGE = Path("/etc/az-hub/page.json")
STYLE = PAGE.with_name("appearance.json")
APP = Path("/opt/az-hub-page")


def job_properties(kind: str) -> list[str]:
    """Bound the *new* unit. A service started by PID 1 does not inherit caller limits."""
    if kind not in ("page", "home", "vless", "awg2", "awg31", "update", "restore", "base"):
        raise ValueError("Unknown maintenance job")
    caps = [
        "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "SETUID", "SETGID",
        "KILL",
    ]
    properties = [
        "UMask=0077", "NoNewPrivileges=yes", "LimitCORE=0", "PrivateTmp=yes",
        "ProtectClock=yes", "ProtectKernelLogs=yes", "LockPersonality=yes",
        "InaccessiblePaths=-/root/.ssh -/root/.gnupg -/root/.aws",
    ]
    if kind != "base":
        caps.extend(("NET_ADMIN", "NET_RAW"))
    if kind not in ("restore", "base"):
        # dpkg, package maintainer scripts, service accounts and HTTPS validation.
        caps.extend(("SETFCAP", "SETPCAP", "SYS_CHROOT", "AUDIT_WRITE", "MKNOD",
                     "NET_BIND_SERVICE", "SYS_RESOURCE"))
    if kind in ("restore", "base", "home"):
        properties.append("ReadOnlyPaths=-/opt/antizapret-awg")
    if kind == "base":
        # The encrypted stock backup privately bind-mounts its staging directory.
        caps.append("SYS_ADMIN")
        properties.extend(("RestrictNamespaces=mnt", "ProtectKernelTunables=yes"))
    elif kind in ("page", "home"):
        properties.append("RestrictNamespaces=yes")
    else:
        # The stock backup binds a private mount. VPN setup uses ip netns.
        caps.append("SYS_ADMIN")
        properties.append("RestrictNamespaces=mnt net")
    if kind == "update":
        # verify_frontend reads /proc/<MainPID>/root after switching bot versions.
        caps.append("SYS_PTRACE")
    if kind in ("awg2", "update"):
        caps.append("SYS_MODULE")
    else:
        properties.append("ProtectKernelModules=yes")
    properties.append("CapabilityBoundingSet=" + " ".join("CAP_" + c for c in caps))
    return ["--property=" + p for p in properties]


def state_dir(root: Path) -> Path:
    """The isolated frontend has no access to the server's state."""
    root = Path(root)
    if os.environ.get("AZ_HUB_BOT_ISOLATED") == "1" or root.parts[-2:] != ("opt", "antizapret-awg"):
        return root
    marker = root / ".state-v1"
    if marker.is_symlink():
        raise ValueError("Проверьте маркер состояния")
    if marker.is_file():
        state = root.parent.parent / "var/lib/az-hub/state"
        if state.is_symlink() or state.parent.is_symlink() or not state.is_dir():
            raise ValueError("Проверьте каталог данных")
        return state
    return root


def managers(root, owner, admins):
    """The first bot.env account is permanent. Delegations are local to this owner."""
    result = {owner} if owner and owner in admins else set()
    path = state_dir(root) / ".bot-superadmins.json"
    try:
        if result and not path.is_symlink() and not path.stat().st_mode & 0o077:
            record = json.loads(path.read_bytes())
            if (isinstance(record, dict) and record.get("owner") == owner
                    and isinstance(record.get("ids"), list)):
                result.update(uid for uid in record["ids"] if type(uid) is int and uid in admins)
    except (OSError, ValueError):
        pass
    return result


def github_json(endpoint, *, timeout=10):
    request = urllib.request.Request("https://api.github.com/repos/blindtechnique/az-hub/" + endpoint,
                                     headers={"User-Agent": "AZ-Hub-release-check",
                                              "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read(4 * 1024 * 1024))
    if not isinstance(data, dict):
        raise ValueError("Invalid GitHub response")
    return data


def release_verifier():
    """Only import from the already installed tool tree, never the incoming checkout."""
    import importlib.util
    here = Path(__file__).resolve().parent
    if here.name == "bot":
        path = here.parent / "az_release.py"
        if not path.exists():
            path = here.parent / "overlay/bin/az_release.py"
    else:
        path = here / "az_release.py"
    spec = importlib.util.spec_from_file_location("az_release", path)
    if path.is_symlink() or not path.is_file() or spec is None or spec.loader is None:
        raise ValueError("Нет установленного модуля проверки подписи AZ Hub")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_release(repo: Path, tag: str) -> None:
    """Check the published asset and its contents against the pinned checkout."""
    import gzip
    import io
    import subprocess
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Недопустимый тег релиза")
    prefix = "az-hub-" + tag[1:]
    name = prefix + ".tar.gz"
    url = "https://github.com/blindtechnique/az-hub/releases/download/" + tag + "/"

    def asset(filename, limit):
        with urllib.request.urlopen(url + filename, timeout=30) as reply:
            if not reply.geturl().startswith("https://"):
                raise ValueError("Небезопасный адрес файла релиза")
            body = reply.read(limit + 1)
        if not body or len(body) > limit:
            raise ValueError("Проверьте размер файла релиза")
        return body

    verifier = release_verifier()
    if tag in verifier.LEGACY:
        revision = subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], timeout=10).decode().strip()
        if revision != verifier.LEGACY[tag]:
            raise ValueError("Старый тег не совпадает с опубликованной ревизией")
        sums = asset("SHA256SUMS", 65536).decode("ascii").splitlines()
        hashes = [line[:64] for line in sums if re.fullmatch(r"[a-f0-9]{64} [ *]" + re.escape(name), line)]
        if len(hashes) != 1:
            raise ValueError("В SHA256SUMS нет однозначной суммы архива")
        digest = hashes[0]
    else:
        digest = verifier.signed_digest(tag, asset)
    raw = asset(name, 32 * 1024**2)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Не совпадает SHA-256 архива релиза")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            published = stream.read(64 * 1024**2 + 1)
        if len(published) > 64 * 1024**2:
            raise ValueError("Слишком большой архив релиза")
        expected = subprocess.check_output(["git", "-C", repo, "archive", "--format=tar",
                                            "--prefix=" + prefix + "/", "HEAD"], timeout=45)
    except (OSError, EOFError, subprocess.SubprocessError) as exc:
        raise ValueError("Не удалось сверить содержимое архива") from exc
    if subprocess.check_output(["git", "-C", repo, "status", "--porcelain", "--untracked-files=all", "--ignored"],
                               timeout=30):
        raise ValueError("Файлы обновления изменились после получения из Git")
    if published != expected:
        raise ValueError("Архив не совпадает с выбранной ревизией Git")


def latest_main_release():
    release = github_json("releases/latest")
    tag = release.get("tag_name")
    target = release.get("target_commitish")
    if (release.get("prerelease") is not False or release.get("draft") is not False
            or not release.get("published_at") or not isinstance(tag, str)
            or not re.fullmatch(r"v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}", tag)
            or not isinstance(target, str) or not re.fullmatch("main|[0-9a-f]{40}", target)):
        return None
    # target_commitish can be a SHA and is ignored by GitHub for existing tags.
    # Check the actual tag against main, also after further commits on main.
    diff = github_json(f"compare/{tag}...main?per_page=1")
    if diff.get("status") not in ("ahead", "identical"):
        return None
    sha = diff["base_commit"]["sha"]
    if not re.fullmatch("[0-9a-f]{40}", sha):
        return None
    return tag, sha


def read(path):
    return path.read_text().strip() if path.is_file() else ""


def channel(dest, default):
    return read(dest / ".layer-branch") or read(state_dir(dest) / ".hub-channel") or default


def revision_file(dest):
    return dest / (".layer-rev" if AWG.exists() else ".hub-rev")


def inventory(dest, default):
    branch = channel(dest, default)
    rev = read(revision_file(dest))
    parts = []
    if AWG.is_file():
        cfg = dict(re.findall(r"(?m)^(LAYER2|LAYER3|LAYER31)=['\"]?([01])", read(AWG)))
        if cfg.get("LAYER2", "1") == "1":
            parts.append("AmneziaWG 2.0")
        if cfg.get("LAYER3") == "1":
            modern = re.search(r"""(?m)^(?:AWG_)?RandomTrailers=['"]?on\b""",
                               read(AWG.with_name("obfuscation3.env")))
            parts.append("AmneziaWG 3.1" if modern else "AmneziaWG 3.0")
        if cfg.get("LAYER31") == "1" and "AmneziaWG 3.1" not in parts:
            parts.append("AmneziaWG 3.1")
    if STATE.is_file():
        parts.append("VLESS")
    page = json.loads(read(PAGE) or "{}")
    style = json.loads(read(STYLE) or "{}")
    if page.get("base") and (APP / "page_server.py").is_file():
        parts.append("Страница подключения" + ("" if page.get("enabled") else " · выдача выключена"))
    if style.get("public"):
        parts.append("Публичная главная")
    parts.append("Telegram-бот и инструменты")
    # Bind confirmation to the component set and local version, not changing traffic counters.
    fingerprint = hashlib.sha256(json.dumps([branch, rev, parts, page, style.get("site"),
                                             read(AWG), str(CURRENT.resolve())]).encode()).hexdigest()
    return dict(branch=branch, rev=rev, parts=parts, fingerprint=fingerprint)


def refs(run, *, timeout=25):
    rc, out, _ = run(["git", "ls-remote", REPO, "refs/heads/main", "refs/heads/alpha",
                      "refs/tags/v*"], timeout=timeout)
    if rc:
        raise ValueError("GitHub недоступен. Повторите проверку позже.")
    lines = dict((ref, sha) for sha, ref in re.findall(r"(?m)^([a-f0-9]{40})\s+(\S+)$", out))
    tags = {}
    for ref, sha in lines.items():
        if re.fullmatch(r"refs/tags/v\d+\.\d+\.\d+", ref):
            tags[lines.get(ref + "^{}", sha)] = ref.split("/v")[-1]
    return {name: lines.get("refs/heads/" + name) for name in CHANNELS}, tags


def version(rev, tags):
    if not re.fullmatch("[0-9a-f]{7,40}", rev):
        return "локальная сборка" if rev else "не определена"
    matches = [label for sha, label in tags.items() if sha.startswith(rev)]
    return matches[0] if len(matches) == 1 else rev[:12]


@lru_cache(maxsize=64)
def commit_stamp(rev):
    """Only cache a confirmed commit time. A transient failure must be retryable."""
    if not re.fullmatch("[0-9a-f]{7,40}", rev):
        raise ValueError("Invalid commit")
    data = github_json("commits/" + rev, timeout=2)
    sha = data["sha"]
    if not re.fullmatch("[0-9a-f]{40}", sha) or not sha.startswith(rev):
        raise ValueError("Unexpected commit")
    stamp = datetime.fromisoformat(data["commit"]["committer"]["date"].replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("Missing timezone")
    return stamp.astimezone(timezone.utc).strftime("%Y%m%d%H%M") + " UTC"


def display_version(rev, tags, branch, dest=None):
    if branch == "alpha":
        if dest is not None:
            try:
                from az_console_info import build_label
            except ImportError:
                pass  # Legacy or standalone bot without the console.
            else:
                local = build_label(dest, rev, branch)
                if local:
                    return local
        try:
            return commit_stamp(rev)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, HTTPException):
            pass
    return version(rev, tags)


@lru_cache(maxsize=8)
def main_version(run, rev):
    _, tags = refs(run, timeout=3)
    label = version(rev, tags)
    if label == rev[:12]:
        raise ValueError("No matching release tag")
    return label


def installed_version(dest, run):
    """Match the updater's revision, even if individual files were replaced."""
    branch = channel(dest, "")
    marker = revision_file(dest)
    rev = read(marker)
    if branch in CHANNELS and re.fullmatch("[0-9a-f]{7,40}", rev):
        if branch == "main":
            try:
                return main_version(run, rev)
            except (OSError, ValueError):
                return version(rev, {})
        return display_version(rev, {}, branch, dest)
    # Legacy installations may have only the layer's install time.
    if not marker.is_file():
        marker = dest / ".layer-rev"
    if marker.is_file():
        return datetime.fromtimestamp(marker.stat().st_mtime, timezone.utc).strftime("%Y%m%d%H%M UTC")
    return "не определена"


def stable_target(current, *, switching=False):
    """Only offer a published release that advances the installed main revision."""
    release = latest_main_release()
    if not release:
        raise ValueError("Нет подтверждённого релиза main")
    tag, sha = release
    if switching:
        return tag, sha, "switch"
    if not re.fullmatch("[0-9a-f]{7,40}", current):
        raise ValueError("Неизвестна установленная ревизия main")
    if sha.startswith(current):
        return tag, sha, "same"
    diff = github_json(f"compare/{current}...{sha}?per_page=1")
    base = diff["base_commit"]["sha"]
    if not re.fullmatch("[0-9a-f]{40}", base) or not base.startswith(current):
        raise ValueError("Не удалось проверить установленную версию")
    status = diff.get("status")
    if status not in ("ahead", "behind"):
        raise ValueError("Истории версий не совпадают")
    return tag, sha, "update" if status == "ahead" else "newer"


def legacy_release(tag):
    return tuple(map(int, tag.removeprefix("v").split("."))) <= (1, 1, 1)


def switch_blocker(dest, tag):
    """Block downgrades that cannot read the active state or access policy."""
    version = tuple(map(int, tag.removeprefix("v").split(".")))
    if version > (1, 5, 1):
        return ""
    if (dest / ".state-v1").exists():
        return "Этот релиз не поддерживает отдельный каталог данных AZ Hub. Останьтесь на текущей версии. Для возврата к старой системе восстановите согласованный снимок ВМ на отдельном стенде и сверьте права, ключи и расход. Не удаляйте .state-v1."
    try:
        dest = state_dir(dest)
        registry = dest / "client-registry.json"
        if registry.is_symlink() or STATE.is_symlink() or (dest / "bot.env").is_symlink():
            raise ValueError
        groups = json.loads(registry.read_bytes())["groups"] if registry.exists() else {}
        if any("connections" in group for group in groups.values()):
            return "Релиз не поддерживает отдельные права подключений. Останьтесь на текущей версии, чтобы сохранить ограничения клиентов."
        if not legacy_release(tag):
            return ""
        for group in groups.values():
            if "disabled_modes" in group.get("access", {}):
                return "Релиз не поддерживает раздельное отключение режимов доступа."
            budget = group.get("budget", {})
            if group.get("speed") or budget.get("throttle"):
                return "Релиз не поддерживает ограничения скорости."
            if "period" in budget:
                return "Релиз не поддерживает автоматическое обновление квоты."
        if STATE.exists():
            users = json.loads(STATE.read_bytes()).get("users", {})
            if any(u.get("hub_access", {}).get("disabled_modes") for u in users.values()):
                return "Релиз не поддерживает отключённые режимы VLESS."
        if (dest / "bot.env").exists():
            from telegram_store import configured_ids
            admins = configured_ids(dest)
            if not admins:
                raise ValueError
            if len(set(admins)) > 1:
                return "Релиз не сохраняет разделение прав администраторов."
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        return "Не удалось проверить совместимость настроек с релизом."
    return ""


def discover(dest, branch, run, target=None):
    info = inventory(dest, branch)
    heads, tags = refs(run)
    target = target or branch
    if target == "main":
        tag, sha, info["stable"] = stable_target(info["rev"], switching=branch != "main")
        if branch != target:
            info["blocker"] = switch_blocker(dest, tag)
            if legacy_release(tag) and not info["blocker"]:
                info["warning"] = "В этом релизе нет меню смены канала. Для возврата в alpha понадобится установщик."
        heads["main"] = sha
        tags[sha] = tag[1:]
    sha = heads.get(target)
    if sha:
        current = info["rev"]
        same = target == branch and bool(re.fullmatch("[a-f0-9]{7,40}", current)) and sha.startswith(current)
        available = display_version(sha, tags, target, dest)
        installed = available if same else display_version(current, tags, branch, dest)
        if not same and installed == available and available.endswith(" UTC"):
            installed += " · " + current[:7]
            available += " · " + sha[:7]
        if info.get("stable") == "newer":
            installed = "сборка после " + available
        info.update(installed=installed, available=available)
    return info, heads, tags


if __name__ == "__main__":
    import sys
    try:
        if len(sys.argv) == 4 and sys.argv[1] == "verify":
            verify_release(Path(sys.argv[2]), sys.argv[3])
            print("verified")
            sys.exit(0)
        mode, local = sys.argv[1:]
        if mode not in ("check", "update", "switch", "menu"):
            raise ValueError
        tag, sha, status = stable_target(local, switching=mode == "switch")
        if mode == "check":
            print(sha if status == "update" else local)
        elif status in ("same", "newer") and mode != "menu":
            print("current")
        elif status == "newer":
            raise ValueError
        else:
            print(tag, sha)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, HTTPException):
        sys.exit("Не удалось подтвердить обновление main до стабильного релиза.")
