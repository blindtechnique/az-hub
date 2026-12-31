#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Installed as az-awg2-update. Parse the whole function before updating this file.
set -euo pipefail

update() {
    (( EUID == 0 )) || { echo "Запустите от root" >&2; exit 1; }
    if [[ $# == 1 && $1 == --recover ]]; then
        local runner=/var/lib/az-awg2-update/bin/safe_update.py
        [[ -f "$runner" ]] || { echo "Нет локального журнала обновления" >&2; exit 1; }
        exec python3 -EsB "$runner" --recover
    fi
    (( $# <= 1 )) || { echo "Укажите только ветку обновления" >&2; exit 2; }
    menu=0
    if [[ ${1:-} == --menu ]]; then
        [[ -t 0 && -f /etc/amnezia/amneziawg/services.env ]] || {
            echo "Меню доступно в терминале на настроенном сервере AWG" >&2
            exit 1
        }
        menu=1
        shift
    fi
    branch=${1:-}
    if [[ -z "$branch" ]]; then
        branch=$(cat /opt/antizapret-awg/.layer-branch)
    fi
    git check-ref-format --branch "$branch" >/dev/null
    local ref="$branch" expected="" selection mode=update current="" channel="" helper
    if [[ "$branch" == main ]]; then
        helper=/opt/antizapret-awg/hub_update.py
        if [[ -f "${BASH_SOURCE[0]%/*}/bot/hub_update.py" ]]; then
            helper="${BASH_SOURCE[0]%/*}/bot/hub_update.py"
        fi
        if [[ -r /opt/antizapret-awg/.layer-rev ]]; then
            current=$(cat /opt/antizapret-awg/.layer-rev)
        fi
        if [[ -r /opt/antizapret-awg/.layer-branch ]]; then
            channel=$(cat /opt/antizapret-awg/.layer-branch)
        fi
        if [[ "$channel" == alpha ]]; then
            mode=switch
        elif [[ "$menu" == 1 ]]; then
            mode=menu
        fi
        selection=$(python3 -IB "$helper" "$mode" "$current") || exit 1
        if [[ "$selection" == current ]]; then
            echo "Новых стабильных релизов AZ Hub нет."
            return 0
        fi
        read -r ref expected <<< "$selection"
        [[ "$ref" =~ ^v[0-9]+[.][0-9]+[.][0-9]+$ && "$expected" =~ ^[0-9a-f]{40}$ ]] || exit 1
    fi
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    git clone --depth 1 --branch "$ref" https://github.com/blindtechnique/az-hub.git "$work/repo"
    if [[ "$branch" == main ]]; then
        [[ "$(git -C "$work/repo" rev-parse HEAD)" == "$expected" ]] || {
            echo "Релиз изменился. Повторите проверку." >&2
            exit 1
        }
        [[ "$(python3 -IB "$helper" verify "$work/repo" "$ref")" == verified ]] || {
            echo "Не удалось сверить выпуск AZ Hub. Проверьте подпись, SHA256SUMS, SBOM и архив." >&2
            exit 1
        }
        git -C "$work/repo" checkout -b main
    fi
    [[ -f "$work/repo/overlay/bin/safe_update.py" && -f "$work/repo/overlay/bin/awg_rollback.py" ]] || {
        echo "Ветка $branch не поддерживает безопасное обновление с откатом" >&2
        exit 1
    }
    if [[ $menu == 1 ]]; then
        AWG_REPO_BRANCH="$branch" bash "$work/repo/install.sh"
        return
    fi
    AWG_REPO_BRANCH="$branch" bash "$work/repo/install.sh" --safe-update </dev/null
}

update "$@"
