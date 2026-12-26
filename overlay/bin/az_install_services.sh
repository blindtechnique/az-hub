#!/usr/bin/env bash
# Установка статистики, развёртывание бота и управление администраторами. Подключается из install.sh.

setup_stats() {
    AWG_REPO_BRANCH="$REPO_BRANCH" python3 -IB "$REPO_DIR/overlay/bin/az_paths.py" --deploy || return 1
    DATA_DIR=/var/lib/az-hub/state
    STATE="$DATA_DIR/install-state.env"
    python3 -B "$REPO_DIR/overlay/bin/component_bundle.py" "$DEST/components.pyz" || return 1
    log "Статистика (venv + systemd timer)…"
    if [ -f "$DEST/az_geo.py" ]; then
        report_stage geo
        if python3 -IB "$DEST/az_geo.py" setup; then report_stage geo ok
        else report_stage geo warn; log "Геолокация пока недоступна. Продолжаю установку."; fi
    fi
    apt-get install -y python3-venv >/dev/null 2>&1 || true
    [ -d "$DEST/venv" ] || python3 -m venv "$DEST/venv"
    cp "$REPO_DIR/bot/awg-stats.service" "$REPO_DIR/bot/awg-stats.timer" /etc/systemd/system/
    cp "$REPO_DIR/bot/awg-expire.service" "$REPO_DIR/bot/awg-expire.timer" /etc/systemd/system/ 2>/dev/null || true
    local result=ok
    "$DEST/venv/bin/python" "$DEST/awg_stats.py" init 2>/dev/null || result=warn
    systemctl daemon-reload
    systemctl enable --now awg-stats.timer awg-expire.timer 2>/dev/null || result=warn
    report_stage stats "$result"
}

_deploy_bot() {  # _deploy_bot <token> <admins> — общая часть установки/обновления бота
    local token="$1" admins="$2"
    if [[ ! "$token" =~ ^[0-9]+:[A-Za-z0-9_-]+$ || ! "$admins" =~ ^[0-9]+(,[0-9]+)*$ ]]; then
        err "Проверь формат токена и списка администраторов"
        return 2
    fi
    if installer_ui && [ ! -e /etc/systemd/system/awg-bot.service ] && [ ! -e "$DATA_DIR/bot.env" ] \
            && [ "$OFFER_BOT_APPROVAL" = 1 ]; then
        python3 -IB "$REPO_DIR/overlay/bin/az_approval.py" --offer || return 1
    fi
    log "Установка бота…"
    printf '%s\n%s\n' "$token" "$admins" | python3 -IB "$REPO_DIR/overlay/bin/bot_upgrade.py" --install "$REPO_BRANCH" || return 1
    if [ -f "$STATE" ] && grep -q '^AWG_BOT_TOKEN=.' "$STATE"; then
        sed -i "s/^AWG_BOT_TOKEN=.*/AWG_BOT_TOKEN=''/" "$STATE"
    fi
    # запомним факт установки бота в state (для --update)
    if [ -f "$STATE" ]; then
        sed -i "s#^AWG_BOT_INSTALL=.*#AWG_BOT_INSTALL='1'#" "$STATE" 2>/dev/null \
            || echo "AWG_BOT_INSTALL='1'" >> "$STATE"
    fi
    log "Бот запущен. Напиши ему /start"
}

# ── действующие настройки бота ───────────────────────────────────────────────
# Установщик за свою историю держал токен и админов в двух разных местах, и на
# живых серверах встречаются оба: сначала — строки Environment= в юните, позже —
# отдельный bot.env с правами 600 (юнит в /etc/systemd/system читается всеми,
# и токен оттуда утекал любому локальному пользователю).
#
# Читаем по убыванию свежести: bot.env → install-state.env → юнит. Раньше
# смотрели только в юнит, и на новой раскладке «Enter = оставить текущее»
# не срабатывало никогда: _deploy_bot как раз вычищает эти строки из юнита.
bot_prev() {  # bot_prev <имя переменной>
    local key="$1" v=""
    [ -f "$DATA_DIR/bot.env" ] && v="$(sed -n "s/^${key}=//p" "$DATA_DIR/bot.env" 2>/dev/null | head -1)"
    if [ -z "$v" ] && [ -f "$STATE" ]; then
        v="$(sed -n "s/^${key}=//p" "$STATE" 2>/dev/null | head -1)"
        v="${v%\'}"; v="${v#\'}"      # в STATE значения записаны в одинарных кавычках
    fi
    if [ -z "$v" ] && [ -f /etc/systemd/system/awg-bot.service ]; then
        v="$(sed -n "s/^Environment=${key}=//p" /etc/systemd/system/awg-bot.service 2>/dev/null | head -1)"
    fi
    printf '%s' "$v"
}

# ── сменить список админов, не переустанавливая бота ──────────────────────────
# awg_bot.py читает AWG_BOT_ADMINS один раз при старте процесса, поэтому хватает
# правки строки и рестарта юнита: venv, зависимости и токен не трогаем. Список
# ЗАМЕНЯЕТСЯ целиком — перечислять надо всех, включая себя.
set_bot_admins() {  # set_bot_admins <chat_id через запятую>
    local admins="$1" unit=/etc/systemd/system/awg-bot.service
    [ -f "$unit" ] || { err "Бот не установлен. Сначала: bash install.sh --install-bot"; exit 1; }
    # Проверяем до записи: пустое значение или мусор в списке молча лишают
    # доступа ВСЕХ — бот с пустым ADMINS не отвечает никому и падает на старте.
    case "$admins" in
        ''|*[!0-9,]*|,*|*,|*,,*)
            err "chat_id — только цифры через запятую, без пробелов: «$admins»"
            err "Пример: bash install.sh --bot-admins 111222333,444555666"
            exit 2 ;;
    esac
    if [ -f "$DATA_DIR/bot.env" ] && grep -q '^AWG_BOT_ADMINS=' "$DATA_DIR/bot.env"; then
        sed -i "s#^AWG_BOT_ADMINS=.*#AWG_BOT_ADMINS=${admins}#" "$DATA_DIR/bot.env"
        log "Обновлён $DATA_DIR/bot.env"
    elif grep -q '^Environment=AWG_BOT_ADMINS=' "$unit" 2>/dev/null; then
        sed -i "s#^Environment=AWG_BOT_ADMINS=.*#Environment=AWG_BOT_ADMINS=${admins}#" "$unit"
        systemctl daemon-reload
        log "Обновлён $unit (раскладка до переноса токена в bot.env)"
    else
        err "не нашёл, где заданы админы: ни $DATA_DIR/bot.env, ни Environment= в юните"
        exit 1
    fi
    # STATE держим в согласии: из него setup_bot берёт значения при переустановке
    # слоя, и рассинхрон вернул бы старый список в самый неожиданный момент.
    if [ -f "$STATE" ] && grep -q '^AWG_BOT_ADMINS=' "$STATE"; then
        sed -i "s#^AWG_BOT_ADMINS=.*#AWG_BOT_ADMINS='${admins}'#" "$STATE"
    fi
    systemctl restart awg-bot
    log "Админы бота: $admins"
    log "Проверка:  journalctl -u awg-bot -n 3 --no-pager   (бот печатает список при старте)"
}

setup_bot() {  # вызывается из awg_layer при первичной установке (данные из STATE)
    [ "${AWG_BOT_INSTALL:-0}" = 1 ] || { log "Бот не выбран — пропуск"; report_stage bot skip; return; }
    report_stage bot
    local t="${CLI_BOT_TOKEN:-}" a="${AWG_BOT_ADMINS:-}"
    # бот мог ставиться позже через --install-bot: тогда в STATE флаг есть,
    # а токена нет — берём действующие значения оттуда, где они реально лежат
    [ -z "$t" ] && t="$(bot_prev AWG_BOT_TOKEN)"
    [ -z "$a" ] && a="$(bot_prev AWG_BOT_ADMINS)"
    if [ -z "$t" ] || [ -z "$a" ]; then
        log "Бот: нет токена/chat_id — пропуск (доустановка: bash install.sh --install-bot)"
        report_stage bot warn
        return
    fi
    _deploy_bot "$t" "$a"
    report_stage bot ok
}

# ── доустановка бота ОТДЕЛЬНО, после установки слоя (--install-bot) ───────────
install_bot_only() {
    if [ ! -f /etc/amnezia/amneziawg/services.env ]; then
        log "Слой AmneziaWG ещё не установлен. Сначала: bash install.sh"
        exit 1
    fi
    local token="$CLI_BOT_TOKEN" admins="$CLI_BOT_ADMINS"
    # ре-инсталл поверх существующего бота: подставим прошлые значения как дефолт
    local prev_token="" prev_admins=""
    if [ -f /etc/systemd/system/awg-bot.service ]; then
        prev_token="$(bot_prev AWG_BOT_TOKEN)"
        prev_admins="$(bot_prev AWG_BOT_ADMINS)"
        log "Бот уже установлен — обновлю токен/админов (Enter = оставить текущее)."
    fi
    # Токен спрашиваем, только если его негде взять: менять один лишь список
    # админов — самая частая операция, и требовать ради неё лезть в @BotFather
    # за токеном незачем.
    if [ -z "$token" ] && [ -z "$prev_token" ]; then
        IFS= read -rsp "  Токен бота (@BotFather): " token; echo >&2
    fi
    [ -z "$token" ] && token="$prev_token"
    if [ -z "$admins" ]; then
        read -rp "  chat_id админов (через запятую)${prev_admins:+ [$prev_admins]}: " admins
        [ -z "$admins" ] && admins="$prev_admins"
    fi
    if [ -z "$token" ] || [ -z "$admins" ]; then
        log "❌ Нужны и токен, и chat_id. Примеры:"
        log "   bash install.sh --install-bot --bot-admins 111222333"
        log "   bash install.sh --bot-admins 111222333,444555666   (только админы)"
        exit 2
    fi
    if installer_ui && [ -z "$CLI_BOT_TOKEN$CLI_BOT_ADMINS" ]; then
        review_install "Telegram-бот" "Применить" "Telegram ID · $admins" \
            "Бот и сбор статистики будут установлены или обновлены." || exit 0
    fi
    _deploy_bot "$token" "$admins"
    # статистика могла быть не поднята, если слой ставили с --no-bot — гарантируем
    setup_stats
}

remove_bot_only() {
    if [ ! -f /etc/systemd/system/awg-bot.service ]; then
        log "Бот не установлен — нечего удалять."
        exit 0
    fi
    log "Удаляю Telegram-бот (слой AmneziaWG и клиенты остаются)…"
    python3 -IB "$REPO_DIR/overlay/bin/bot_upgrade.py" --remove || return 1
    rm -f "$DEST/bot/"{archive_core,archive_bridge,backup_restore,bot_schedule,bot_notifications,notify_sources,telegram_store,bot_admins,bot_components,bot_doctor,bot_jobs,bot_keyboard,client_card,mt_card,client_creation,client_devices,client_list,client_limits,profile_files,profile_status,client_routes,message_format,bot_info,profile_actions,legacy_clients,client_groups,registry_reader,client_sharing,page_appearance,antizapret_settings,protocol_settings,awg_settings,vless_settings,vless_clients,bot_updates,hub_update,update_install,update_recovery,vless_delivery,awg_bot}.py
    [ -f "$STATE" ] && sed -i "s#^AWG_BOT_INSTALL=.*#AWG_BOT_INSTALL='0'#" "$STATE" 2>/dev/null || true
    log "✅ Бот удалён. Вернуть: bash install.sh --install-bot"
}
