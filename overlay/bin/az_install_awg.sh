#!/usr/bin/env bash
# Установка, обновление и возобновление работы со слоем AmneziaWG. Подключается из install.sh.

# ════════════════════════════════════════════════════════════════════════════
#  ШАГ 2: слой AmneziaWG параллельно установленному AntiZapret (без перезагрузки)
# ════════════════════════════════════════════════════════════════════════════

awg_layer() {
    local resolved
    local -a fields
    # Resolve preset overrides in the read-only plan just as in collect_choices.
    local -a overrides=("" "" "" "" "")
    if [ "$PLAN" = 1 ] && [ -n "$CLI_PRESET" ]; then
        overrides=("$CLI_PRESET" "$CLI_TEMPLATE" "$CLI_PRESET3" "$CLI_TEMPLATE3" "$CLI_FP")
    fi
    resolved="$(install_plan layer "$STATE" "$CLI_AWG_VER" "${overrides[@]}")" || return 2
    mapfile -t fields <<< "$resolved"
    [ "${#fields[@]}" = 11 ] && [ "${fields[10]}" = end ] || return 2
    local V="${fields[0]}" P="${fields[1]}" T="${fields[2]}" P3="${fields[3]}" T3="${fields[4]}"
    local F="${fields[5]}" M="${fields[6]}" H="${fields[7]}"
    # Читает setup_bot из az_install_services.sh.
    # shellcheck disable=SC2034
    local AWG_BOT_INSTALL="${fields[8]}" AWG_BOT_ADMINS="${fields[9]}"
    local version=3.1
    if [ -s /etc/amnezia/amneziawg/obfuscation3.env ] &&
       ! grep -Eq "^AWG_RandomTrailers=['\"]?on['\"]?$" /etc/amnezia/amneziawg/obfuscation3.env; then
        version=3.0
    fi
    case "$V" in
        2)    log "Слой AmneziaWG 2.0 параллельно ванили (обфускация $P/${T:-default}, MTU $M)…" ;;
        3)    log "Слой AmneziaWG $version параллельно ванили (userspace-датапас)…" ;;
        both) log "Слои AmneziaWG 2.0 и $version параллельно ванили…" ;;
    esac
    # ветку передаём вниз: integration запишет её в .layer-branch, и проверка
    # обновлений будет сравнивать с той же веткой, откуда ставили
    # --reconfigure передаём вниз: без него интеграция не отличала бы
    # «обнови код» от «выпусти новый профиль» и перевыпускала бы всегда.
    # Через ${VAR:+…} нельзя: RECONFIGURE это 0 или 1, оба непустые, и
    # флаг уезжал бы вниз ВСЕГДА — то есть ровно наоборот.
    local rec="" plan=""
    # Явный --preset — тоже просьба сменить профиль: он минует меню (см. main),
    # и без этой ветки новый пресет попадал бы в install-state.env, а
    # obfuscation.env оставался прежним — `awg-obfuscation --show` врал бы.
    if [ "$RECONFIGURE" = 1 ] || [ -n "$CLI_PRESET" ]; then rec=--reconfigure; fi
    # --plan строит отчёт теми же функциями, что и реальный прогон,
    # и возвращается, ничего не изменив
    if [ "$PLAN" = 1 ]; then plan=--plan; fi
    local -a options3=()
    [ -z "${CLI_TRAILERS:-}" ] || options3+=(--random-trailers "$CLI_TRAILERS")
    [ -z "${CLI_COOKIES:-}" ] || options3+=(--disable-cookies "$CLI_COOKIES")
    [ -z "${CLI_MTU3:-}" ] || options3+=(--mtu3 "$CLI_MTU3")
    local expect_fresh=0
    if [ "$PLAN" = 0 ] && [ "$RESUMING" = 0 ] && { [ "$FIRST_INSTALL" = 1 ] || ! layer_installed; }; then
        { exec 9>/run/az-hub-first-awg.lock; } || return 2
        flock -n 9 || { log "Установка AWG ещё выполняется."; return 2; }
        expect_fresh=1
    fi
    local awg_step=both
    if [ "$V" != both ]; then awg_step="awg$V"; fi
    if [ "$expect_fresh" = 1 ] || [ "$RESUMING" = 1 ]; then
        report_start
        report_stage stock found
        if [ "$RESUMING" = 1 ]; then report_stage resume ok; fi
        report_stage "$awg_step"
    fi
    AZ_FIRST_DRAFT="${PENDING_STATE:-}" AZ_RESUMING="$RESUMING" AZ_FOLLOW="${vless:-}" \
    AZ_EXPECT_FRESH="$expect_fresh" AZ_HUB_WIZARD=1 AWG_REPO_BRANCH="$REPO_BRANCH" \
    bash "$REPO_DIR/patches/antizapret-awg-integration.sh" --awg "$V" $rec $plan "${options3[@]}" \
        --preset "$P" ${T:+--template "$T"} --fp "$F" --mtu "$M" ${H:+--host "$H"} \
        ${AZ_PORT_CHOICE:+--az-port "$AZ_PORT_CHOICE"} \
        ${VPN_PORT_CHOICE:+--vpn-port "$VPN_PORT_CHOICE"} \
        ${P3:+--preset3 "$P3"} ${T3:+--template3 "$T3"} \
        ${AZ3_PORT_CHOICE:+--az3-port "$AZ3_PORT_CHOICE"} \
        ${VPN3_PORT_CHOICE:+--vpn3-port "$VPN3_PORT_CHOICE"}
    # план на этом кончается: ни статистику, ни бота он не трогает
    [ "$PLAN" = 1 ] && return 0
    if [ "$RESUMING" = 1 ]; then python3 -B "$FIRST_TOOL" verify; fi
    # Existing servers keep their saved settings until integration succeeds.
    if [ "$expect_fresh$RESUMING" = 00 ]; then publish_choices; fi
    report_stage "$awg_step" ok
    report_stage stats
    setup_stats
    setup_bot
    if [ "$expect_fresh" = 1 ] || [ "$RESUMING" = 1 ]; then
        report_stage speed
        if python3 -IB "$DEST/az_ovpn_speed.py" --install; then report_stage speed ok
        else report_stage speed warn; log "Скорость OpenVPN недоступна. Проверьте az-hub --ovpn-speed status."; fi
    else
        upgrade_ovpn_speed
    fi
    report_stage save
    publish_choices
    report_stage save ok
    if [ "$expect_fresh" = 1 ] || [ "$RESUMING" = 1 ]; then
        rm -f -- "$FIRST_RECORD"
        { exec 9>&-; } || return 2
    fi
    if [ -t 0 ]; then
        report_stage address
        configure_endpoints
        report_stage address ok
    fi
    echo
    log "✅ Готово. AmneziaWG работает параллельно штатным сервисам AntiZapret."
    log "   Порты AWG закреплены в /etc/amnezia/amneziawg/services.env"
    case "$V" in
        2) log "   Клиенты:  awg-client add myphone antizapret" ;;
        3) log "   Клиенты:  awg-client add myphone antizapret3   (слой $version)" ;;
        *) log "   Клиенты 2.0:  awg-client add myphone antizapret"
           log "   Клиенты $version:  awg-client add myphone antizapret3" ;;
    esac
    log "   Проверка связности:  awg-doctor"
}

# ── обновление кода без переконфигурации (обфускация, порты и клиенты не меняются)
configure_endpoints() {
    AWG_REPO_BRANCH="$REPO_BRANCH" python3 -B "$REPO_DIR/overlay/bin/parallel31.py" --endpoints
}

update_overlay_locked() (
    # A safe update already holds the public lock and supplies a private one.
    # Do not let a child inherit the descriptor or block the statistics init.
    exec 9>>"${AWG_LOCK:-/run/antizapret-awg.lock}" || return 1
    flock -w 15 9 || { log "AWG занят другой операцией. Обновление не начато."; return 1; }
    if [ -e /var/lib/az-awg2-update/pending.json ] && [ "${AWG_RECOVERY_OWNER:-}" != az-awg2 ]; then
        log "Сначала завершите откат обновления AWG."
        return 1
    fi
    AWG_DEFER_REVISION=1 AWG_REPO_BRANCH="$REPO_BRANCH" bash "$REPO_DIR/patches/antizapret-awg-integration.sh" --update 9>&-
)

upgrade_ovpn_speed() {
    python3 -IB "$DEST/az_ovpn_speed.py" --install ||
        log "Скорость OpenVPN недоступна. Проверьте az-hub --ovpn-speed status."
}

update_layer() {
    base_installed || { log "AntiZapret не установлен — нечего обновлять"; exit 1; }
    if [ ! -f /etc/amnezia/amneziawg/services.env ]; then
        log "Слой AmneziaWG ещё не установлен. Запусти без --update для установки."
        exit 1
    fi
    local dir=/etc/amnezia/amneziawg
    local parallel=0
    grep -Eq "^MODE=['\"]?parallel['\"]?$" "$dir/services.env" && parallel=1
    if [ "$parallel" = 1 ] && [ -t 0 ] && ! grep -q '^LAYER31=1' "$dir/services.env" &&
       ! grep -Eq "^AWG_RandomTrailers=['\"]?on['\"]?$" "$dir/obfuscation3.env" 2>/dev/null; then
        if ask_yn "Добавить AWG 3.1, сохранив все действующие подключения?" n suggest-yes; then
            AWG_REPO_BRANCH="$REPO_BRANCH" python3 -B "$REPO_DIR/overlay/bin/parallel31.py" --add31
            return
        fi
    fi
    log "Обновление кода без изменения профилей, портов и клиентов"
    log "Экземпляры OpenVPN без обработчика скорости перезапустятся. Подключения к ним прервутся."
    # Commit the revision only once the final locked refresh has succeeded.
    update_overlay_locked || return 1
    setup_stats
    AWG_DEFER_REVISION=1 AWG_REPO_BRANCH="$REPO_BRANCH" python3 -B "$REPO_DIR/overlay/bin/parallel31.py" --refresh-bot || return 1
    if [ "$parallel" = 0 ]; then
        log "Сохранён старый режим. Для отдельных адресов и 3.1 нужна миграция --migrate."
    elif [ -t 0 ]; then
        configure_endpoints
    fi
    echo
    [ "${AWG_VERIFY_UPDATE:-0}" = 1 ] && return 0
    upgrade_ovpn_speed
    log "✅ Обновление завершено. Если меняли адрес, проверьте Endpoint на устройствах."
}

# ── миграция со старых режимов replace/keep на parallel ──────────────────────
migrate_layer() {
    if [ ! -f /etc/amnezia/amneziawg/services.env ]; then
        log "Слой AmneziaWG не установлен — мигрировать нечего."
        exit 1
    fi
    local cur; cur="$(. /etc/amnezia/amneziawg/services.env 2>/dev/null; echo "${MODE:-replace}")"
    # Метка незавершённой миграции важнее записанного режима: интеграция пишет
    # MODE=parallel вторым шагом, и после смерти на любом из следующих здесь
    # коротило бы на «миграция не нужна» — то есть штатный путь до починки не
    # доходил вовсе. Имя файла продублировано намеренно: install.sh не читает
    # переменные интеграции, и связь между ними держит тест.
    if [ "$cur" = parallel ] && [ ! -s /etc/amnezia/amneziawg/.migrate-in-progress ]; then
        log "Уже режим parallel — миграция не нужна."
        exit 0
    fi
    echo
    log "⚠️ Миграция режима '$cur' → parallel:"
    log "   • ванильный WireGuard вернётся в исходное состояние (порты, редиректы);"
    log "   • AmneziaWG переедет на интерфейсы antizapret-awg/vpn-awg и новый порт;"
    log "   • ключи клиентов сохранятся, но КОНФИГИ ПРИДЁТСЯ РАЗДАТЬ ЗАНОВО"
    [ "$cur" = replace ] && log "     (меняются порт Endpoint и туннельный IP)" \
                         || log "     (меняется порт Endpoint)"
    ask_yn "Продолжить миграцию?" n || { log "Отменено"; exit 0; }
    bash "$REPO_DIR/patches/antizapret-awg-integration.sh" --migrate \
        ${AZ_PORT_CHOICE:+--az-port "$AZ_PORT_CHOICE"} \
        ${VPN_PORT_CHOICE:+--vpn-port "$VPN_PORT_CHOICE"}
}

remove_layer() {
    exec python3 -IB "$REPO_DIR/overlay/bin/az_uninstall.py"
}

after_first_awg() {
    if [ "$1" = 1 ]; then
        log "AWG установлен. Если прервёшь настройку VLESS, продолжи через пункт 10 меню."
        export AZ_VLESS_TOOLS_INSTALLED=1
        report_stage vless
        bash "$REPO_DIR/install.sh" --vless
        return
    fi
    report_stage vless skip
    bash "$REPO_DIR/install.sh" --page --first
    if [ ! -x /usr/local/bin/az-vless ] && [ ! -f "$DEST/.vless-tools" ] && [ -t 0 ]; then
        python3 -IB "$REPO_DIR/overlay/bin/az_calls.py" --first ||
            log "Звонки WhatsApp не настроены. Проверьте раздел «Компоненты»."
    fi
}

resume_first_awg() {
    local opts rc=0 vless token_available=0 action
    [ -t 0 ] && [ "$SETUP_MENU" = 1 ] || {
        log "Первая установка AWG прервана. Запустите bash install.sh в терминале для продолжения."
        return 2
    }
    # Keep a second invocation out until the pending state has been published.
    { exec 9>/run/az-hub-first-awg.lock; } || return 2
    flock -n 9 || { log "Установка AWG ещё выполняется."; return 2; }
    [ -f "$FIRST_RECORD" ] || return 2
    pending_choices || return 2
    if [ -n "$(bot_prev AWG_BOT_TOKEN)" ]; then token_available=1; fi
    opts="$(python3 -B "$FIRST_TOOL" resume-plan "$STATE" "$token_available")" || rc=$?
    [ "$rc" != 3 ] || return 0
    [ "$rc" = 0 ] || return 2
    IFS=: read -r CLI_COOKIES vless action <<< "$opts"
    [[ "$action" = ready || "$action" = token ]] || return 2
    RESUMING=1
    if [ "$action" = token ]; then
        ask_valid CLI_BOT_TOKEN "  › Токен @BotFather · ввод скрыт  " '^[0-9]+:[A-Za-z0-9_-]+$' "Проверьте токен Telegram."
    fi
    awg_layer
    if [ -n "$vless" ]; then after_first_awg "$vless"; fi
}
