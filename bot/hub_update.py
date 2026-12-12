"""Read the installed AZ Hub inventory and resolve a specific official Git revision."""
import hashlib
import json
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


def github_json(endpoint):
    request = urllib.request.Request("https://api.github.com/repos/blindtechnique/az-hub/" + endpoint,
                                     headers={"User-Agent": "AZ-Hub-release-check",
                                              "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        data = json.loads(response.read(4 * 1024 * 1024))
    if not isinstance(data, dict):
        raise ValueError("Invalid GitHub response")
    return data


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
    return read(dest / ".layer-branch") or read(dest / ".hub-channel") or default


def inventory(dest, default):
    branch = channel(dest, default)
    rev = read(dest / (".layer-rev" if AWG.exists() else ".hub-rev"))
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


def refs(run):
    rc, out, _ = run(["git", "ls-remote", REPO, "refs/heads/main", "refs/heads/alpha",
                      "refs/tags/v*"], timeout=25)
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
