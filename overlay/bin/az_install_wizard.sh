#!/usr/bin/env bash
# Диалог установки, временный план, журнал и публикация настроек. Подключается из install.sh.

# Only interactive installs own a report. Child wizards append typed events.
report_start() {
    installer_ui || return 0
    REPORT_TOOL="$REPO_DIR/overlay/bin/az_install_report.py"
    if ! AZ_HUB_INSTALL_LOG="$(python3 -B "$REPORT_TOOL" start)"; then
        log "Журнал этапов недоступен."
        return 0
    fi
    export AZ_HUB_INSTALL_LOG
    trap 'report_finish "$?"' EXIT
}

report_stage() {
    [ -n "${REPORT_TOOL:-}" ] && [ -n "${AZ_HUB_INSTALL_LOG:-}" ] || return 0
    python3 -B "$REPORT_TOOL" mark "$@" || log "Не удалось записать этап установки."
}

report_finish() {
    local rc=$1
    if [ -n "${PENDING_STATE:-}" ]; then rm -f -- "$PENDING_STATE" || true; fi
    python3 -B "$REPORT_TOOL" finish "$rc" || log "Журнал этапов недоступен."
    return "$rc"
}

# надёжный y/n: читает с терминала (важно при bash <(curl…), где stdin — не tty),
# срезает пробелы/CR, нормализует регистр. Принимает y/yes/д/да.
# /dev/tty может существовать, но не открываться (нет управляющего терминала —
# например при `ssh host 'bash -s' < script`). Проверяем именно ОТКРЫТИЕ.
has_tty() { (exec </dev/tty) 2>/dev/null; }

# Строгий да/нет: принимаем только явный ответ, всё остальное переспрашиваем.
# Раньше любой мусор молча означал «нет», и установка тихо уходила не по той
# ветке — например без бота.
ask_yn() {  # ask_yn "<вопрос>" <default: y|n> → 0 если да
    local q="$1" def="${2:-n}" a src=/dev/stdin tries=0
    has_tty && src=/dev/tty
    if [ -t 0 ] && [ "${3:-}" = suggest-yes ]; then def=y; fi
    if [ -t 0 ] && [ -t 2 ] && command -v python3 >/dev/null; then
        a="$(python3 -B "$REPO_DIR/overlay/bin/az_prompt.py" confirm "$q" "$def" < "$src")" || exit 2
        [ "$a" = y ]
        return
    fi
    if [ "$def" = y ]; then q+=" (Да/Нет) [д] "; else q+=" (Да/Нет) [н] "; fi
    while :; do
        a=""
        read -rp "$q" a < "$src" || { [ "$tries" = 0 ] || exit 2; a="$def"; }
        # tr понижает регистр только латиницы — кириллицу доводим sed'ом,
        # иначе «НЕТ» заглавными не распознаётся
        a="$(printf '%s' "$a" | tr -d '[:space:]\r' | tr 'A-Z' 'a-z' \
             | sed 's/Д/д/g; s/А/а/g; s/Н/н/g; s/Е/е/g; s/Т/т/g')"
        [ -z "$a" ] && a="$def"
        case "$a" in
            y|yes|д|да)  return 0 ;;
            n|no|н|нет)  return 1 ;;
        esac
        tries=$((tries + 1))
        if [ "$tries" -ge 5 ]; then
            echo "Пять неверных ответов. Установка отменена." >&2
            exit 2
        fi
        printf '    Введите Д или Н. Можно также Y или N. Enter — вариант по умолчанию.\n' >&2
    done
}

read_choice() {
    local result
    if [ -t 0 ] && [ -t 2 ] && command -v python3 >/dev/null; then
        result="$(python3 -B "$REPO_DIR/overlay/bin/az_prompt.py" choice "Выбор" "$2")" || return 2
    else
        read -rp "Выбор [$2]: " result || return 2
    fi
    printf -v "$1" '%s' "$result"
}

# Ввод с проверкой по регулярке: не пускаем дальше, пока не введено корректное.
ask_valid() {  # ask_valid <имя_переменной> "<подсказка>" <регулярка> "<пояснение>" [дефолт]
    local __var="$1" q="$2" re="$3" hint="$4" def="${5:-}" v src=/dev/stdin tries=0
    has_tty && src=/dev/tty
    while :; do
        v=""
        if [[ "$__var" = BOT_TOKEN || "$__var" = CLI_BOT_TOKEN ]]; then
            read -rsp "$q" v < "$src" || return 1
            echo >&2
        else
            read -rep "$q" v < "$src" || v="$def"
        fi
        v="$(printf '%s' "$v" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        [ -z "$v" ] && v="$def"
        if [ -n "$v" ] && [[ "$v" =~ $re ]]; then
            printf -v "$__var" '%s' "$v"; return 0
        fi
        tries=$((tries + 1))
        [ "$tries" -ge 5 ] && { log "корректное значение не введено"; return 1; }
        printf '    %s\n' "$hint" >&2
    done
}

installer_ui() {
    [ -t 0 ] && [ -t 2 ] && [ "${TERM:-}" != dumb ] &&
        command -v python3 >/dev/null && [ -f "$REPO_DIR/overlay/bin/az_prompt.py" ] &&
        [ -f "$REPO_DIR/overlay/bin/az_install.py" ] && [ -f "$REPO_DIR/overlay/bin/az_console.py" ]
}

review_install() {
    local decision
    decision="$(python3 -B "$REPO_DIR/overlay/bin/az_prompt.py" review "$@")" || return 2
    [ "$decision" = y ]
}

install_plan() {
    python3 -EBs "$REPO_DIR/overlay/bin/az_install_plan.py" "$@"
}

pending_choices() {
    PENDING_STATE="$(mktemp /run/az-hub-install.XXXXXXXX)" || return 2
    trap 'rm -f -- "$PENDING_STATE"' EXIT
    STATE="$PENDING_STATE"
}

collect_choices() {
    local existing=0 ui=0 bot=0 follow=0 draft rc=0
    local BOT_INSTALL=0 BOT_TOKEN="" BOT_ADMINS=""
    local -a values
    AZ_PORT_CHOICE=""; VPN_PORT_CHOICE=""; AZ3_PORT_CHOICE=""; VPN3_PORT_CHOICE=""
    if layer_installed; then existing=1; fi
    if installer_ui; then ui=1; fi
    if [ -f /etc/systemd/system/awg-bot.service ]; then bot=1; fi
    if [ -x /usr/local/bin/az-vless ]; then follow=1; fi
    draft="$(install_plan draft "$STATE" "$CLI_AWG_VER" "$CLI_PRESET" "$CLI_TEMPLATE" \
        "$CLI_PRESET3" "$CLI_TEMPLATE3" "$CLI_FP" "$RECONFIGURE" "$existing" "$ui" \
        "${1:-}" "$NO_BOT" "$bot" "$follow" "$RESERVED_PORTS" "$CLI_PORTS" "$CLI_PORTS3" \
        "$CLI_TRAILERS" "$CLI_COOKIES" "$CLI_MTU3")" || rc=$?
    if [ "$rc" = 3 ]; then
        # Возвращаем результат в install_components.
        # shellcheck disable=SC2034
        if [ "${1:-}" = first-menu ]; then cancelled=1; return 0; fi
        exit 0
    fi
    [ "$rc" = 0 ] || return 2
    if [ "$draft" = reuse ]; then
        log "Использую сохранённые ответы. Сброс через --reconfigure"
        return 0
    fi
    mapfile -t values <<< "$draft"
    [ "${#values[@]}" = 16 ] && [ "${values[15]}" = end ] || return 2
    # Выбранные порты читает awg_layer.
    # shellcheck disable=SC2034
    AZ_PORT_CHOICE="${values[8]}" VPN_PORT_CHOICE="${values[9]}" \
        AZ3_PORT_CHOICE="${values[10]}" VPN3_PORT_CHOICE="${values[11]}"
    # Локальная переменная вызывающей install_components.
    # shellcheck disable=SC2034
    if [ -n "${values[13]}" ]; then vless="${values[13]}"; fi
    CLI_MTU3="${values[14]}"
    # Only this shell sees credentials. Never include a token in child arguments or drafts.
    case "${values[12]}" in
        existing) BOT_INSTALL=1 ;;
        credentials)
            ask_valid BOT_TOKEN "  › Токен @BotFather · ввод скрыт  " '^[0-9]+:[A-Za-z0-9_-]+$' \
                "Проверьте токен Telegram." || return 2
            ask_valid BOT_ADMINS "  › Telegram ID владельца и администраторов  " '^[1-9][0-9]*(,[1-9][0-9]*)*$' \
                "Введите числовые ID через запятую. Первым укажите владельца." || return 2
            BOT_INSTALL=1 ;;
        ask)
            if ask_yn "Установить Telegram-бот для управления клиентами, статистикой и резервными копиями?" n suggest-yes; then
                if ask_valid BOT_TOKEN "  Токен бота (@BotFather): " '^[0-9]+:[A-Za-z0-9_-]+$' \
                       "Формат: 123456789:AA...  (цифры, двоеточие, ключ)" \
                   && ask_valid BOT_ADMINS "  Твой chat_id (число, у @userinfobot): " '^[0-9]+(,[0-9]+)*$' \
                       "Только число или числа через запятую, не @username."; then
                    BOT_INSTALL=1
                else
                    log "Токен/chat_id не введены — бот пропущен"
                fi
            fi ;;
        skip) ;;
        *) return 2 ;;
    esac
    umask 077
    pending_choices || return 2
    # Токен нужен setup_bot в текущем shell.
    # shellcheck disable=SC2034
    if [ -n "$BOT_TOKEN" ]; then CLI_BOT_TOKEN="$BOT_TOKEN"; fi
    install_plan write "$STATE" "${values[@]:0:8}" "$BOT_INSTALL" "$BOT_ADMINS" || return 2
}

publish_choices() {
    [ -n "${PENDING_STATE:-}" ] || return 0
    # First install and resume can migrate the data directory after drafting.
    local target="$DATA_DIR/install-state.env"
    install_plan publish "$target" "$PENDING_STATE" || return 2
    rm -f -- "$PENDING_STATE"
    if [ -z "${AZ_HUB_INSTALL_LOG:-}" ]; then trap - EXIT; fi
    PENDING_STATE=""
    STATE="$target"
}
