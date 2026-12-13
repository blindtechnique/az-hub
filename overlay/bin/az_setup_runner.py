#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
az_setup_runner.py — проверка обновлений кода для Telegram-бота.

Полное обновление AntiZapret из бота НЕ выполняется: надёжно проехать
интерактивную анкету setup.sh (промпты `read -e -i`) автоматически не удаётся —
ответы рассинхронизируются и ломают маршрутизацию/DNS. Обновление AntiZapret
делается штатной командой в терминале сервера. Здесь остаётся только проверка,
есть ли смысл обновляться.

Действия:
  check-updates   сравнить код setup.sh AntiZapret и HEAD ветки слоя на GitHub
                  с зафиксированными версиями. JSON в stdout. При первом запуске,
                  если базовой версии ещё нет, — записать текущую как базовую
                  (тогда «изменений нет», а следующий релиз апстрима уже покажется).
"""

import argparse
from pathlib import Path
import hashlib
import re
import json
import subprocess
import sys

AZ_SETUP_URL = ("https://raw.githubusercontent.com/GubernievS/"
                "AntiZapret-VPN/main/setup.sh")
LAYER_REPO = "https://github.com/blindtechnique/az-hub.git"
AZ_SHA_FILE = "/opt/antizapret-awg/.az-setup-sha"
LAYER_REV_FILE = "/opt/antizapret-awg/.layer-rev"
LAYER_BRANCH_FILE = "/opt/antizapret-awg/.layer-branch"
BOT_ENV = "/opt/antizapret-awg/bot.env"
LOCAL_SETUP = "/root/antizapret/setup.sh"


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


def _remote_file_sha(url):
    r = sh(["curl", "-fsSL", "--retry", "3", url], timeout=90)
    if r.returncode != 0 or not r.stdout:
        return ""
    return hashlib.sha256(r.stdout.encode()).hexdigest()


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

    # AntiZapret: хэш кода setup.sh. Локальный setup.sh не сохраняется после
    # установки, поэтому базой служит зафиксированный хэш (.az-setup-sha).
    up_sha = _remote_file_sha(AZ_SETUP_URL)
    loc_sha = _read(LOCAL_SETUP)
    if loc_sha:
        loc_sha = hashlib.sha256(loc_sha.encode()).hexdigest()
    else:
        loc_sha = _read(AZ_SHA_FILE)
    known = bool(loc_sha)
    if not known and up_sha:
        # первый запуск — зафиксировать текущую версию как базовую
        _write(AZ_SHA_FILE, up_sha)
        loc_sha = up_sha
    res["antizapret"] = {
        "remote": up_sha[:12], "local": loc_sha[:12],
        "changed": known and bool(up_sha) and up_sha != loc_sha,
        "known": known,
    }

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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["check-updates"])
    ap.add_argument("--antizapret-only", action="store_true", help="Проверить только код AntiZapret")
    args = ap.parse_args()
    print(json.dumps(check_updates(antizapret_only=args.antizapret_only), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
