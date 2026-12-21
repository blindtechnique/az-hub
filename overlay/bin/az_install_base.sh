#!/usr/bin/env bash
# Проверка и установка штатной базы AntiZapret. Подключается из install.sh.

# ════════════════════════════════════════════════════════════════════════════
#  ШАГ 1 (опционально): установка базового AntiZapret (перезагружает сервер)
# ════════════════════════════════════════════════════════════════════════════
preflight_base() {
    if [ -f /var/run/reboot-required ]; then
        log "⚠️ Нужна перезагрузка перед установкой базы (осталась от обновления ядра):"
        log "    reboot   — затем снова: bash install.sh --install-base"
        exit 0
    fi
    if [[ -e /etc/amnezia/amneziawg/services.env || -e /etc/antizapret-vless/state.json ||
          -e /root/antizapret ]] || compgen -G '/etc/wireguard/*.conf' >/dev/null ||
          compgen -G '/etc/openvpn/server/*.conf' >/dev/null; then
        log "Найдена существующая установка VPN. --install-base предназначен для чистой машины."
        return 1
    fi
}

verify_base_checkout() {
    local tmp="$1" ref="$2" tree="$3"
    if [[ $(git -C "$tmp" rev-parse --verify 'FETCH_HEAD^{commit}') != "$ref" ||
          $(git -C "$tmp" rev-parse --verify 'FETCH_HEAD^{tree}') != "$tree" ]]; then
        log "Полученная ревизия или состав файлов AntiZapret отличается от проверенного. Установка остановлена."
        return 2
    fi
}

check_base_script() {
    bash -n "$1" || return 1
    # The pinned upstream ends in a reboot command without a final newline.
    # Refuse to run if a regenerated patch accidentally retains it.
    local rc=0
    grep -Eq '^[[:space:]]*((/usr)?/s?bin/)?(reboot|shutdown|poweroff|systemctl[[:space:]]+(reboot|poweroff))([[:space:];&]|$)' "$1" || rc=$?
    [[ $rc == 1 ]] || { log "Не удалось исключить автоматическую перезагрузку в setup.sh"; return 1; }
}

install_base() {
    if base_installed; then
        log "AntiZapret уже установлен — база не нужна. Запусти без --install-base для слоя AmneziaWG."
        exit 0
    fi
    local ref="caee9eb71f15b3ad6beba5a7a82769faa658e33f"
    local tree="106a2c14050d744106b5832845f1549903154a37"
    if [[ -n ${ANTIZAPRET_REF:-} && $ANTIZAPRET_REF != "$ref" ]]; then
        log "Для установки базы разрешена только проверенная ревизия $ref. Уберите ANTIZAPRET_REF."
        return 2
    fi
    log "Установка базового AntiZapret (GubernievS)…"
    preflight_base
    command -v python3 >/dev/null || {
        log "Для проверки сети нужен Python 3. Установите его через apt-get install python3 и повторите --install-base."
        return 2
    }
    local network_plan archive importer="$REPO_DIR/overlay/bin/az_base_install.py"
    archive="$(python3 -B "$importer" preview)" || return 2
    if [[ "$archive" != none ]]; then
        [[ "$archive" =~ ^[0-9a-f]{64}$ ]] || return 2
        log "Найден штатный архив AntiZapret. Будут восстановлены ключи, клиенты, списки и пользовательские скрипты."
        log "Используйте только доверенную копию. Выберите прежние подсети, DNS и порты. Архив останется в /root."
    fi
    network_plan="$(python3 -B "$REPO_DIR/overlay/bin/base_network.py" preview)" || return 2
    if [[ "$network_plan" != unchanged ]]; then
        [[ "$network_plan" =~ ^[0-9a-f]{64}$ ]] || return 2
        ask_yn "Если вход по IPv4 проверен, сохранить копию и отключить блок IPv6?" n || {
            log "Установка отменена. Сетевой файл сохранён без изменений."
            return 2
        }
    fi
    if [ -t 0 ]; then
        echo "Базовая установка изменит сеть, DNS и пакеты ОС. Сохраните доступ к консоли хостера."
        if installer_ui; then
            local network_note="Конфликтов IPv6 в проверенных файлах ifupdown не найдено."
            if [ "$network_plan" != unchanged ]; then network_note="Будет создана копия ifupdown и отключён блок IPv6."; fi
            review_install "Проверка чистого VPS" "Установить AntiZapret" \
                "Только для чистого сервера. Изменятся сеть, DNS и пакеты ОС." "$network_note" \
                "Проверьте SSH по IPv4 и доступ к консоли хостера. Полного отката нет." \
                "После перезагрузки запустите установщик AZ Hub повторно." || return 2
        else
            ask_yn "Это чистый VPS. Установить AntiZapret?" n || return 2
        fi
    fi
    report_start
    report_stage base
    apt-get -o Acquire::Retries=3 update
    apt-get -o Acquire::Retries=3 install -y git
    local tmp ssh_unit=""
    tmp="$(mktemp -d /root/az-base.XXXXXXXX)"
    git init -q "$tmp"
    git -C "$tmp" fetch --depth 1 "$UPSTREAM_REPO" "$ref"
    verify_base_checkout "$tmp" "$ref" "$tree" || return 2
    git -C "$tmp" checkout -q --detach "$ref"
    git -C "$tmp" apply --check "$REPO_DIR/patches/base-install.patch"
    git -C "$tmp" apply "$REPO_DIR/patches/base-install.patch"
    check_base_script "$tmp/setup.sh" || return 1
    log "База $(git -C "$tmp" rev-parse HEAD), рабочий каталог $tmp. Включи WireGuard."
    log "Перед перезагрузкой проверь SSH из второй сессии. Сохрани доступ к консоли хостера."
    if systemctl is-active --quiet ssh.socket; then ssh_unit=ssh.socket
    elif systemctl is-active --quiet ssh.service; then ssh_unit=ssh.service
    fi
    local result=0
    install -Dm755 "$REPO_DIR/overlay/bin/az_base_download.py" "$tmp/az-list-bin/curl" || return 1
    python3 -B "$REPO_DIR/overlay/bin/base_network.py" apply "$network_plan" || return 2
    AZ_BASE_SOURCE="$tmp" AZ_BASE_IMPORT="$importer" AZ_BASE_ARCHIVE="$archive" bash "$tmp/setup.sh" || result=$?
    if [[ -n "$ssh_unit" ]] && ! systemctl is-active --quiet ssh.socket ssh.service; then
        systemctl start "$ssh_unit" || { log "Проверь SSH в консоли хостера"; return 1; }
    fi
    (( result == 0 )) || return "$result"
    python3 -B "$importer" finish "$archive" || return 1
    report_stage base ok
    local extra_list=/root/antizapret/download/antifilter-download-domain.txt
    if [ -e "$extra_list.tmp" ] && [ ! -s "$extra_list" ]; then
        report_stage lists warn
    fi
    if [[ -f /var/lib/az-hub/recovery/state.json ]]; then
        log "База установлена. Дождитесь проверки ключей в мастере восстановления."
    else
        log "Проверь SSH, затем перезагрузи VPS вручную. После загрузки проверь AntiZapret и запусти bash install.sh для выбора AWG и VLESS Reality."
    fi
}
