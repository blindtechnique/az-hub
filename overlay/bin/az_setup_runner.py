#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read-only comparison of AntiZapret with the AZ Hub installation reference."""
import base64
import argparse
from pathlib import Path
import hashlib
import re
import json
import subprocess
import sys
import os

# Also loaded directly by path, without the overlay on sys.path.
_BIN = str(Path(__file__).resolve().parent)
if _BIN not in sys.path:
    sys.path.insert(0, _BIN)
from az_base_update import AZ_SERVERS, ovpn_template

LAYER_REPO = "https://github.com/blindtechnique/az-hub.git"
LAYER_REV_FILE = "/opt/antizapret-awg/.layer-rev"
LAYER_BRANCH_FILE = "/opt/antizapret-awg/.layer-branch"
BOT_ENV = ("/var/lib/az-hub/state/bot.env" if os.path.isfile("/opt/antizapret-awg/.state-v1")
           else "/opt/antizapret-awg/bot.env")


def sh(cmd, timeout=60):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception:  # noqa: BLE001
        return subprocess.CompletedProcess(cmd, 1, "", "")


def _read(path):
    try:
        return open(path, encoding="utf-8").read().strip()
    except OSError:
        return ""


def _write(path, data):
    try:
        open(path, "w", encoding="utf-8").write(data)
    except OSError:
        pass


# Reviewed *installation* source. A match does not authorize an in-place upgrade.
BASE_COMMIT = "caee9eb71f15b3ad6beba5a7a82769faa658e33f"
BASE_TREE = "106a2c14050d744106b5832845f1549903154a37"
# The latest reviewed transition is distinct from the initial install pin.
REVIEWED_COMMIT = "8ebf3cfee61efd5b990b65d8458c22d9d23c8da3"
REVIEWED_TREE = "f614540c7016da9474b4f58c0a98e030bb81a8b1"
LIST_PATH = re.compile(r"setup/root/antizapret/download/[A-Za-z0-9._-]+\.txt")
DOC_PATH = re.compile(r"(?:[^/]+\.(?:md|markdown|rst)|docs/(?:[^/]+/)*[^/]+\.(?:md|markdown|rst|txt))", re.I)
API = "https://api.github.com/repos/GubernievS/AntiZapret-VPN/"
OID = re.compile("[0-9a-f]{40}")
WATCHDOG = "setup/root/antizapret/watchdog.sh"
UNIT = "setup/etc/systemd/system/antizapret.service"
PARSER = "setup/root/antizapret/parse.sh"
CONNECT = "setup/etc/openvpn/server/scripts/client-connect.sh"
MANAGED_CONNECT = "9b442d5133f9a0a69e208bd567d32a48f76e0a061223bd474eed1f69f1f0eaef"
STOCK_CONNECT_BLOB = "f6974e511d2faa462ae3888c7e4d9f58e0decebf"
# Read-only identification: exact SHA256 of each MTU-preserving variant
# maps to its own upstream Git blob. Never normalize arbitrary edits.
PROTECTED_PARSERS = {
    "61a2bd3eeab4d6a582c6db82a012aa531ff6d64a7042c25f126c4018e1de24cd": "a2b77da020d248be5e3045ccea6356f7d908c8fe",
    "cf1193d2ab3bbf44301043c6ccb5fc43c7ff189e72a058e346c8b15e4ec2dbda": "a2b77da020d248be5e3045ccea6356f7d908c8fe",
    "0a26ce45b0408a1788f83c05fa1d7a81acf5b79a0c6fedbf5a961c701452cd98": "a5bab1f23adf0e0011d4dd397307346cd191ec7d",
    "14ee877c830f433aaedd93c163df68c935502379c00dc0dce21e95db0c5ffd42": "8ded6d5f5921c7e00a873905b288f3b9529f9e03",
    "2c8eabd375478277061edec4772b44b081332dd1b5f17f408424504f7d3c4ee4": "a5bab1f23adf0e0011d4dd397307346cd191ec7d",
    "c9660a8dcdb05aa7c7b4e97e6fa207554fa06165e02cffe8b1edd7ba3507104a": "8ded6d5f5921c7e00a873905b288f3b9529f9e03",
    "cc7fcacd3595edd2958c1eb6fcb21b93a3e4d4c061d4732213614d1bdaec0082": "9bcbc78bd04064ed1557c6598974de3d7f8de082",
    "b482dc439dd5bb720d17dd835764f77b52e2ab61612805823cd3c81248908136": "418e1f3327ffdaa2f7c6380134e520a7a29737be",
    "a7f3aa8d2ed1c030635922b612ed82f229c371ad369698e041bf085b6a04a0cd": "8ded6d5f5921c7e00a873905b288f3b9529f9e03",
}
OVPN_SAMPLES = tuple("setup/" + name for name in AZ_SERVERS)
SAMPLES = ("setup/root/antizapret/client.sh", PARSER, CONNECT, *OVPN_SAMPLES,
           "setup/root/antizapret/proxy.py", UNIT, WATCHDOG)
LIMIT = 2 * 1024 * 1024


def _github(endpoint):
    """Fixed HTTPS origin, no redirects, credentials, git checkout or shell."""
    proc = subprocess.run(
        ["curl", "-q", "-fsS", "--proto", "=https", "--max-time", "9", "--connect-timeout", "4",
         "--max-filesize", str(LIMIT), API + endpoint],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=11, check=True)
    if len(proc.stdout) > LIMIT:
        raise ValueError("Слишком большой ответ")
    doc = json.loads(proc.stdout)
    if not isinstance(doc, dict):
        raise ValueError("Ошибка формата")
    return doc


def _oid(value):
    if not isinstance(value, str) or not OID.fullmatch(value):
        raise ValueError("Нет ревизии")
    return value


def _tree(oid):
    data = _github("git/trees/" + _oid(oid) + "?recursive=1")
    if data["sha"] != oid or data["truncated"] is not False or not isinstance(data["tree"], list):
        raise ValueError("Неполное дерево")
    files = {}
    for item in data["tree"]:
        path = item["path"]
        if not isinstance(path, str) or not path or path in files or not isinstance(item["mode"], str):
            raise ValueError("Ошибка дерева")
        # Never use an upstream path as a local filename or a URL.
        if item["type"] != "tree":
            files[path] = (_oid(item["sha"]), item["mode"], item["type"])
    if "setup.sh" not in files or files["setup.sh"][2] != "blob" or files["setup.sh"][1] not in ("100644", "100755"):
        raise ValueError("Нет установщика")
    return files


def _blob_id(raw):
    return hashlib.sha1(b"blob %d\0" % len(raw) + raw, usedforsecurity=False).hexdigest()


def _questions(blob):
    doc = _github("git/blobs/" + _oid(blob))
    if doc["encoding"] != "base64" or doc["sha"] != blob or not isinstance(doc["content"], str):
        raise ValueError("Неизвестный формат")
    raw = base64.b64decode("".join(doc["content"].split()), validate=True)
    if _blob_id(raw) != blob:
        raise ValueError("Содержимое setup.sh изменилось")
    # Hints only. The gate is the exact revision and tree, never these heuristics.
    return [line.strip() for line in raw.decode().splitlines() if re.match(r"^\s*read\s", line)]


def _section(path):
    if path == "setup.sh":
        return "установщик"
    if path == WATCHDOG:
        return "сторож WARP"
    if path.startswith("setup/etc/systemd/"):
        return "службы"
    if path.startswith("setup/etc/knot-resolver/"):
        return "DNS"
    if path.startswith("setup/etc/openvpn/"):
        return "OpenVPN"
    if path.startswith("setup/etc/wireguard/"):
        return "WireGuard"
    if path.endswith("/client.sh"):
        return "клиенты"
    if "/download/" in path or path.endswith("/parse.sh"):
        return "обработка списков"
    if path.endswith(".md"):
        return "документация"
    return "прочие файлы"


def _code_files(files):
    """Ignore ordinary documentation and list data, never executables or symlinks."""
    return {path: entry for path, entry in files.items()
            if entry[1:] != ("100644", "blob") or not (LIST_PATH.fullmatch(path) or DOC_PATH.fullmatch(path))}


def code_change(previous):
    """Return the new poll cursor and whether unreviewed code changed."""
    main = _github("commits/main")
    head = _oid(main["sha"])
    if not previous or previous == head:
        return head, False
    current = _oid(main["commit"]["tree"]["sha"])
    previous = _oid(previous)
    if current == REVIEWED_TREE:
        return head, False
    prior = {BASE_COMMIT: BASE_TREE, REVIEWED_COMMIT: REVIEWED_TREE}.get(previous)
    if not prior:
        old = _github("commits/" + previous)
        if old["sha"] != previous:
            raise ValueError("Ошибка исходной ревизии")
        prior = _oid(old["commit"]["tree"]["sha"])
    if current == prior:
        return head, False
    code = _code_files(_tree(current))
    if code == _code_files(_tree(prior)):
        return head, False
    # A poll can span a reviewed update followed by a list or documentation
    # commit. The reviewed update has its own per-server notice.
    if prior != REVIEWED_TREE and code == _code_files(_tree(REVIEWED_TREE)):
        return head, False
    return head, True


def _compare(reference, target):
    reference, target = _code_files(reference), _code_files(target)
    paths = sorted(p for p in reference.keys() | target.keys() if reference.get(p) != target.get(p))
    changes = {"count": len(paths), "sections": sorted({_section(p) for p in paths})}
    if "setup.sh" in paths:
        before, after = (_questions(t["setup.sh"][0]) for t in (reference, target))
        if before != after:
            old = {line.split()[-1] for line in before}
            new = {line.split()[-1] for line in after}
            changes["questions"] = dict(added=len(new - old), removed=len(old - new),
                                        warp_mtu=any(line.endswith(" WARP_MTU") and line not in before for line in after))
    return changes


def _local(root):
    """Read only fixed paths. Neither setup nor services.env are executable input."""
    settings = root / "root/antizapret/setup"
    result = {}
    if not settings.is_file():
        return result
    text = settings.read_text(errors="replace")
    plan = root / "etc/amnezia/amneziawg/services.env"
    saved = plan.read_text(errors="replace") if plan.is_file() else ""
    for key in ("ALTERNATIVE_CLIENT_IP", "ALTERNATIVE_FAKE_IP"):
        flags = re.findall(rf"(?m)^{key}=['\"]?([yn])['\"]?[ \t]*$", text)
        if len(flags) == 1:
            result[key] = flags[0]
        old = re.findall(rf"(?m)^BASE_{key}=([yn])$", saved)
        if len(old) == 1 and old != flags:
            result["mismatch"] = True
    mtu = re.findall(r"(?m)^WARP_MTU=([0-9]{4})[ \t]*$", text)
    if len(mtu) == 1 and mtu[0] != "1280":
        result["warp_mtu"] = int(mtu[0])
    unit = root / UNIT.removeprefix("setup/")
    script = root / WATCHDOG.removeprefix("setup/")
    parser = settings.parent/"parse.sh"
    if parser.is_file() and not parser.is_symlink() and parser.stat().st_size <= LIMIT:
        result["protected_mtu"] = hashlib.sha256(parser.read_bytes()).hexdigest() in PROTECTED_PARSERS
    result["watchdog"] = (script.is_file() and unit.is_file() and
                          "ExecStartPost=/root/antizapret/watchdog.sh" in unit.read_text(errors="replace").splitlines())
    return result


def _proxy_blob(raw, settings):
    # Stock setup.sh substitutes the Fake IP prefix twice on the --fake-cidr line.
    # Only reverse that exact substitution for comparison with the Git blob.
    client = settings.get("ALTERNATIVE_CLIENT_IP")
    if settings.get("ALTERNATIVE_FAKE_IP") == "n" and client in ("y", "n"):
        prefix = b"172.30.0.0/15" if client == "y" else b"10.30.0.0/15"
        lines = raw.splitlines(keepends=True)
        for i, line in enumerate(lines):
            if b'add_argument("--fake-cidr"' in line and line.count(prefix) == 2:
                lines[i] = line.replace(prefix, b"198.18.0.0/15")
                return _blob_id(b"".join(lines))
    return _blob_id(raw)


def _sample(root, reference, target, settings=None):
    """Classify a small fixed sample, including code refreshed by doall.sh."""
    versions = set()
    examined = 0
    for name in SAMPLES:
        path = root / name.removeprefix("setup/")
        if not path.exists() and not path.is_symlink():
            local = None
        elif not path.is_file() or path.is_symlink() or path.stat().st_size > LIMIT:
            versions.add("other")
            continue
        else:
            raw = path.read_bytes()
            if name == "setup/root/antizapret/proxy.py":
                local = _proxy_blob(raw, settings if settings is not None else _local(root))
            elif name == PARSER:
                local = PROTECTED_PARSERS.get(hashlib.sha256(raw).hexdigest(), _blob_id(raw))
            elif name == CONNECT and hashlib.sha256(raw).hexdigest() == MANAGED_CONNECT:
                local = STOCK_CONNECT_BLOB
            elif name in OVPN_SAMPLES:
                # The two IPv6 revisions have the same client-connect hook.
                local = _blob_id(ovpn_template(name, raw))
            else:
                local = _blob_id(raw)
            examined += 1
        old = reference[name][0] if name in reference else None
        new = target[name][0] if name in target else None
        if local not in (old, new):
            versions.add("other")
        elif old != new:
            # An absent new file alone does not prove that the old version is installed.
            if local is not None:
                versions.add("reference" if old == local else "target")
            else:
                versions.add("missing")
    if {"target", "reference"} <= versions:
        return "mixed"
    if examined < 3 or "other" in versions or ("target" in versions and "missing" in versions):
        return "other"
    if "reference" in versions:
        return "reference"
    return "target" if "missing" not in versions else "other"


def review_base(root=Path("/")):
    review = dict(state="unavailable", reference=BASE_COMMIT, apply=False)
    try:
        review["settings"] = _local(root)
    except OSError:
        review["settings"] = {}
    try:
        main = _github("commits/main")
        sha = _oid(main["sha"])
        tree = _oid(main["commit"]["tree"]["sha"])
        review["commit"] = sha
        if sha == BASE_COMMIT and tree != BASE_TREE:
            raise ValueError("Ошибка дерева исходной ревизии")
        reference = _tree(BASE_TREE)
        target = reference if tree == BASE_TREE else _tree(tree)
        if sha == REVIEWED_COMMIT and tree != REVIEWED_TREE:
            raise ValueError("Ошибка дерева проверенной ревизии")
        baseline = reference
        if tree != BASE_TREE:
            baseline = target if tree == REVIEWED_TREE else _tree(REVIEWED_TREE)
            review["compared_to"] = REVIEWED_COMMIT
        review["changes"] = _compare(baseline, target)
        review["state"] = "reference" if sha == BASE_COMMIT else "unverified"
        if review["settings"]:
            sample = _sample(root, reference, target, review["settings"])
            review["matches"] = sample == "target"
            review["matches_base"] = sample == "reference"
            review["mixed"] = sample == "mixed"
    except (OSError, KeyError, TypeError, ValueError, RecursionError, subprocess.SubprocessError):
        # No fallback to a mutable main URL or a stale success.
        pass
    return review


def review_lines(review):
    lines = ["Проверенная база для установки · " + review["reference"][:12]]
    unchanged = (review["state"] == "unverified" and review.get("compared_to") == REVIEWED_COMMIT
                 and not review["changes"]["count"])
    if "commit" in review and not unchanged:
        lines.append("GitHub main · " + review["commit"][:12])
    if review["state"] == "unavailable":
        lines.append("Не удалось проверить все файлы. Повторите позже.")
    elif review["state"] == "reference":
        lines.append("Код совпадает с версией для первой установки.")
    elif unchanged:
        lines.append("Код AntiZapret не изменился относительно проверенной версии · " + REVIEWED_COMMIT[:12])
        lines.append("Доступность проверенного перехода для сервера указана в плане.")
    else:
        changes = review["changes"]
        if changes["count"]:
            lines.append("Совместимость этой ревизии не подтверждена.")
            lines.append("Изменения с " + review["compared_to"][:12] + " · " + ", ".join(changes["sections"]))
        else:
            lines.append("Состав файлов совпадает, но ревизия другая.")
        if "questions" in changes:
            q = changes["questions"]
            lines.append("Изменились вопросы setup.sh" + (" · MTU WARP" if q["warp_mtu"] else ""))
            if q["added"] or q["removed"]:
                lines.append(f"Новые поля · {q['added']}   Убраны · {q['removed']}")
    lines.append("")
    settings = review["settings"]
    if settings:
        lines.append("Точная ревизия на сервере неизвестна.")
        if review.get("mixed"):
            lines.append("Обнаружены файлы из обеих ревизий. Обновление списков могло заменить часть скриптов.")
        elif review.get("matches_base"):
            lines.append("Проверенные файлы совпадают с базой для установки.")
        elif "matches" in review:
            lines.append("Проверенные файлы соответствуют main с учётом настроек базы." if review["matches"] else
                         "Основные файлы отличаются от main.")
        for key, name in (("ALTERNATIVE_CLIENT_IP", "CLIENT IP"), ("ALTERNATIVE_FAKE_IP", "FAKE IP")):
            value = {"y": "альтернативный", "n": "стандартный"}.get(settings.get(key), "не определён")
            lines.append(f"{name} · {value}")
        if settings.get("protected_mtu"):
            lines.append("Установлен вариант parse.sh от AZ Hub с сохранением MTU WARP.")
        elif "warp_mtu" in settings:
            lines.append(f"MTU WARP · {settings['warp_mtu']}. Перед обновлением проверьте, сохранится ли значение.")
        if settings.get("mismatch"):
            lines.append("⚠️ Выбор подсетей отличается от сохранённого плана AWG. Проверьте настройки базы.")
        lines.append("Сторож WARP · " + ("есть в службе" if settings["watchdog"] else "не найден в службе"))
    else:
        lines.append("Настройки установленной базы не найдены.")
    lines.extend(["", "Проверка завершена. Ничего не изменено. Для проверенного перехода откройте «Обновление AntiZapret».",
                  "⚠️ Ручное обновление AntiZapret может нарушить маршрутизацию. Сохраните прежние подсети и настройки WARP."])
    return lines


def _remote_head(repo, branch="main"):
    if branch == "main" and repo == LAYER_REPO:
        helper = Path(__file__).with_name("hub_update.py")
        if not helper.is_file():
            helper = Path(__file__).resolve().parents[2] / "bot/hub_update.py"
        result = sh([sys.executable, "-IB", str(helper), "check", _read(LAYER_REV_FILE)], timeout=40)
        return result.stdout.strip()[:12] if result.returncode == 0 else ""
    r = sh(["git", "ls-remote", repo, f"refs/heads/{branch}"], timeout=60)
    if r.returncode == 0 and r.stdout:
        return r.stdout.split()[0][:12]
    return ""


def _layer_branch():
    """Ветка, с которой ставили слой.

    Раньше сравнение шло с веткой main, зашитой в умолчание _remote_head: на
    установке с beta ревизии не совпадали никогда, поэтому «есть изменения
    кода» горело вечно — обновление ничего не меняло, а кнопка загоралась
    снова. Ветку помнит .layer-branch, который пишет установщик.
    """
    branch = _read(LAYER_BRANCH_FILE)
    if branch:
        return branch
    # Установки, сделанные до появления .layer-branch, его не имеют. Ветку
    # восстанавливаем из URL, который бот использует для кнопки «Обновить
    # слой»: .../<owner>/<repo>/<branch>/install.sh — и запоминаем на диск,
    # чтобы чинить это один раз.
    for line in _read(BOT_ENV).splitlines():
        if not line.startswith("AWG_INSTALL_SH_URL="):
            continue
        parts = line.split("=", 1)[1].strip().split("/")
        if len(parts) >= 2 and parts[-1] == "install.sh" and parts[-2]:
            _write(LAYER_BRANCH_FILE, parts[-2])
            return parts[-2]
    return "alpha"


def check_updates(*, antizapret_only=False):
    """Есть ли на GitHub изменения КОДА (не списков) — AntiZapret и слоя."""
    res = {}

    review = review_base()
    # .az-setup-sha was seeded from a remote file on first check. It cannot
    # identify an installed commit, even if the cached digest still matches.
    res["antizapret"] = dict(remote=review.get("commit", "")[:12], local="", changed=False,
                             known=False, review=review, lines=review_lines(review))

    if antizapret_only:
        return res

    # Локальная сборка не идентифицирует коммит. Не присваиваем ей HEAD.
    branch = _layer_branch()
    remote = _remote_head(LAYER_REPO, branch).lower()[:12]
    local = _read(LAYER_REV_FILE).lower()
    known = bool(re.fullmatch(r"[0-9a-f]{7,40}", local))
    comparable = known and bool(re.fullmatch(r"[0-9a-f]{12}", remote))
    res["layer"] = {
        "branch": branch, "remote": remote, "local": local,
        "changed": comparable and not (local.startswith(remote) or remote.startswith(local)),
        "known": known,
    }
    return res


def show_review(root=Path("/")):
    review = review_base(root)
    print("AntiZapret · Проверка кода", *review_lines(review), sep="\n")
    return 2 if review["state"] == "unavailable" else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["check-updates", "review-base"])
    ap.add_argument("--antizapret-only", action="store_true", help="Проверить только код AntiZapret")
    args = ap.parse_args()
    if args.action == "review-base":
        return show_review()
    print(json.dumps(check_updates(antizapret_only=args.antizapret_only), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
