#!/usr/bin/env bash
# Выбор компонентов и обслуживание уже установленного слоя. Подключается из install.sh.

installer_menu() {
    local output=$1 default=$2 title=$3 hint=$4 answer item
    shift 4
    if [ -t 0 ] && [ -t 2 ] && [ "${TERM:-}" != dumb ] && command -v python3 >/dev/null && [ -f "$REPO_DIR/overlay/bin/az_console.py" ]; then
        answer="$(python3 -B "$REPO_DIR/overlay/bin/az_prompt.py" menu "$default" "$title" "$hint" "$@")" || return 2
        [[ "$answer" =~ ^[0-9]+$ ]] || return 2
        printf -v "$output" '%s' "$answer"
    else
        printf '\n  AZ Hub · %s\n  %s\n\n' "$title" "$hint"
        for item in "$@"; do
            printf '  %2s) %s\n' "${item%%:*}" "${item#*:}"
        done
        echo "   0) Выход"
        read_choice "$output" "$default" || return 2
    fi
}

menu_existing() {
    if [ ! -t 0 ]; then
        # автоматизация/pipe: молча ничего не ломаем — только безопасное обновление
        log "Слой AmneziaWG уже установлен, терминала нет — выполняю обновление кода"
        log "(обфускация, порты и клиенты не трогаются). Другие действия:"
        log "--reconfigure · --install-bot · --remove-bot · --uninstall"
        update_layer
        exit 0
    fi
    local m b
    local -a items=(
        "1:Переустановить AWG · потребуется заново выдать конфиги"
        "2:Сменить обфускацию · потребуется заново выдать конфиги"
        "3:Telegram-бот · установка, токен и удаление"
        "4:Безопасное обновление с резервной копией и откатом"
        "5:Удалить AZ Hub · сначала показать план"
        "6:Адрес подключения AWG 2.0 и 3.1"
        "7:UDP-порты AWG 2.0 и 3.1"
        "8:Домен маскировки AWG 3.1"
        "9:Добавить отдельный профиль AWG 3.1"
    )
    if [[ -f "$REPO_DIR/vless/setup_vless.py" ]]; then
        items+=("10:VLESS · установка и настройки")
        if [ -x /usr/local/bin/az-vless ]; then
            items+=("11:Обновить бота, статистику и Доктор для VLESS без обновления AWG")
        fi
    fi
    items+=("12:Страница подключения по HTTPS" "13:Заглушка на HTTPS 443")
    items+=("14:Параметры AntiZapret · только просмотр")
    while :; do
        installer_menu m 4 "Обслуживание" "AZ Hub уже установлен. Для обновления выберите пункт 4." "${items[@]}" || exit 2
        [ "$m" = 14 ] || break
        python3 -B "$REPO_DIR/overlay/bin/az_prompt.py" base-info || exit 2
    done
    case "${m:-4}" in
        1)
            log "⚠️ Будет сгенерирован НОВЫЙ профиль обфускации: все розданные"
            log "   клиентам конфиги перестанут работать — их придётся раздать заново."
            ask_yn "Продолжить?" n || { log "Отменено"; exit 0; }
            # Флаг читает awg_layer.
            # shellcheck disable=SC2034
            RECONFIGURE=1
            collect_choices
            awg_layer
            ;;
        2)
            log "⚠️ Новый профиль обфускации с текущими настройками (пресет/шаблон/бот"
            log "   сохраняются). Розданные клиентам конфиги придётся раздать заново."
            if installer_ui; then
                review_install "Новый профиль AWG" "Пересоздать профиль" \
                    "Текущие параметры и настройки бота сохранятся." \
                    "Прежние конфиги перестанут работать. Выдайте клиентам новые." || exit 0
            else
                ask_yn "Продолжить?" n || { log "Отменено"; exit 0; }
            fi
            collect_choices   # STATE есть → ответы берутся сохранённые, без вопросов
            # Пункт обещает НОВЫЙ профиль и уже взял подтверждение. Без этого
            # флага awg_layer уходит в --reapply и молча ничего не меняет —
            # владелец соглашается отключить всех и не получает ничего.
            # Флаг читает awg_layer.
            # shellcheck disable=SC2034
            RECONFIGURE=1
            awg_layer
            ;;
        3)
            if [ -f /etc/systemd/system/awg-bot.service ]; then
                installer_menu b 1 "Telegram-бот" "Изменения затронут службу бота." \
                    "1:Обновить настройки" "2:Удалить бота" || exit 2
                case "${b:-1}" in
                    2)
                        if installer_ui; then
                            review_install "Удаление бота" "Удалить бота" "Управление через Telegram станет недоступно." || exit 0
                        fi
                        remove_bot_only ;;
                    0) log "Выход" ;;
                    *) install_bot_only ;;
                esac
            else
                install_bot_only
            fi
            ;;
        5) remove_layer ;;
        6) configure_endpoints ;;
        7) python3 -B "$REPO_DIR/overlay/bin/parallel31.py" --ports ;;
        8) python3 -B "$REPO_DIR/overlay/bin/parallel31.py" --mimic31 ;;
        9) exec python3 -B "$REPO_DIR/overlay/bin/parallel31.py" --add31 ;;
        12) exec bash "$REPO_DIR/install.sh" --page ;;
        13) exec bash "$REPO_DIR/install.sh" --home ;;
        11) exec bash "$REPO_DIR/install.sh" --vless-tools ;;
        10)
            [[ -f "$REPO_DIR/vless/setup_vless.py" ]] || { err "Нет модуля VLESS"; exit 2; }
            if [[ -x /usr/local/bin/az-vless ]]; then
                exec bash "$REPO_DIR/install.sh" --vless-settings
            fi
            exec bash "$REPO_DIR/install.sh" --vless
            ;;
        4) exec bash "$REPO_DIR/update.sh" "$REPO_BRANCH" ;;
        0) log "Выход" ;;
        *) err "Неизвестный пункт"; exit 2 ;;
    esac
    exit 0
}

# ════════════════════════════════════════════════════════════════════════════
# Only the first interactive installation offers a combined setup. Keep the
# choice out of install-state.env so updates never replay the VLESS wizard.
install_components() {
    local choice default=3 vless=0 installed=0 cancelled=0
    if [ -x /usr/local/bin/az-vless ]; then
        installed=1
        default=4
    fi
    local hint
    local -a items=("1:AmneziaWG 2.0" "2:AmneziaWG 3.1" "3:AmneziaWG 2.0 и 3.1")
    if [[ ${AZ_HUB_NODE_INSTALL:-} == 1 ]]; then
        if [ "$installed" = 1 ]; then
            items+=("4:Настроить VLESS" "5:Статистика и Доктор для VLESS")
        else
            items+=("4:Только VLESS · со статистикой и Доктором")
        fi
        hint="Подключаемый сервер. После установки подключите VPN к управляющему боту по приглашению."
    elif [ "$installed" = 1 ]; then
        items+=("4:Настроить VLESS" "5:Бот, статистика и Доктор для VLESS")
        hint="VLESS установлен. Добавление AWG сохранит его настройки."
    else
        items+=("4:Только VLESS · бот и статистика по выбору")
        hint="К AWG можно добавить VLESS, бота и статистику."
    fi
    hint+=$'\nСтраница подключения работает со всеми установленными протоколами.'
    items+=("6:Страница подключения" "7:Заглушка на HTTPS 443" "8:Параметры AntiZapret · только просмотр")
    while :; do
        installer_menu choice "$default" "Установка поверх AntiZapret" "$hint" "${items[@]}" || return 1
        case "${choice:-$default}" in
            0) return 0 ;;
            1|2|3)
                # Выбор передаётся в collect_choices и awg_layer.
                # shellcheck disable=SC2034
                case "${choice:-$default}" in
                    1) CLI_AWG_VER=2 ;;
                    2) CLI_AWG_VER=3 ;;
                    3) CLI_AWG_VER=both ;;
                esac
                if [ "$installed" = 0 ] && ! installer_ui && ask_yn "Добавить VLESS Reality после установки AWG?" n suggest-yes; then
                    vless=1
                    log "Сначала настроим AWG. Затем откроется мастер VLESS с отдельным подтверждением."
                fi
                cancelled=0
                collect_choices first-menu
                if [ "$cancelled" = 0 ]; then break; fi
                ;;
            4)
                if [ "$installed" = 1 ]; then
                    exec bash "$REPO_DIR/install.sh" --vless-settings
                fi
                exec bash "$REPO_DIR/install.sh" --vless
                ;;
            6) exec bash "$REPO_DIR/install.sh" --page ;;
            7) exec bash "$REPO_DIR/install.sh" --home ;;
            8) python3 -B "$REPO_DIR/overlay/bin/az_prompt.py" base-info || return 2 ;;
            5) if [ "$installed" = 1 ]; then
                   exec bash "$REPO_DIR/install.sh" --vless-tools
               fi
               echo "Сначала установите VLESS." ;;
            *) echo "Выберите один из показанных пунктов." ;;
        esac
    done
    awg_layer
    after_first_awg "$vless"
}
