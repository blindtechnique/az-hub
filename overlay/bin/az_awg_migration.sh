#!/usr/bin/env bash
# Перенос старых режимов replace/keep в parallel для --migrate.
# Использует тот же план и запуск служб, что и обычная установка.

# После миграции клиентам нужно раздать обновлённые конфиги: у keep меняется
# только порт Endpoint, у replace — ещё и туннельный IP (подсеть +1). Ключи
# клиентов НЕ меняются.
_rewrite_client_confs() {  # svc old_subnet new_subnet new_port
    local svc="$1" old_sub="$2" new_sub="$3" new_port="$4"
    local dir="$DATA_DIR/clients/$svc" conf name
    [ -d "$dir" ] || return 0
    for conf in "$dir"/*-am.conf; do
        [ -f "$conf" ] || continue
        python3 - "$conf" "$old_sub" "$new_sub" "$new_port" <<'PY'
import re, sys
path, old, new, port = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
txt = open(path, encoding="utf-8").read()
txt = re.sub(r'(Endpoint = .*:)\d+', r'\g<1>' + port, txt)
if old != new:
    # Address = 10.29.8.X/32 → 10.29.9.X/32 ; AllowedIPs = 10.29.8.0/24 → 10.29.9.0/24
    txt = txt.replace(f"Address = {old}.", f"Address = {new}.")
    txt = txt.replace(f"AllowedIPs = {old}.0/24", f"AllowedIPs = {new}.0/24")
open(path, "w", encoding="utf-8").write(txt)
PY
        name="$(basename "$conf" | sed "s/^${svc}-//;s/-am.conf//")"
        python3 "$DEST/awg-export.py" "$conf" --name "${svc}-${name}" \
            --outdir "$dir" --all >/dev/null 2>&1 || true
        log "  клиент $svc/$name: конфиг и QR обновлены"
    done
}

_renumber_server_peers() {  # conf old_subnet new_subnet
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
txt = open(path, encoding="utf-8").read()
txt = txt.replace(f"AllowedIPs = {old}.", f"AllowedIPs = {new}.")
open(path, "w", encoding="utf-8").write(txt)
PY
}

do_migrate() {
    [ -f "$SERVICES" ] || { err "Слой не установлен — мигрировать нечего"; exit 1; }
    # shellcheck disable=SC1090
    . "$SERVICES"
    local old_mode="${MODE:-replace}"
    # Метка незавершённой операции важнее записанного режима. write_services
    # пишет MODE=parallel вторым шагом, а восстановление ванили — пятым:
    # смерть между ними оставляла «заявлено parallel, работа не доделана», и
    # повторный запуск коротил ровно здесь, выходя с кодом 0. Вместе с MODE
    # терялся и старый режим, то есть доделать было уже нечем — метка хранит
    # его и снимается последним шагом.
    local resumed=0
    if [ -s "$MIGRATE_MARK" ]; then
        # shellcheck disable=SC1090
        . "$MIGRATE_MARK"
        old_mode="${MARK_MODE:-$old_mode}"
        resumed=1
        log "Найдена незавершённая миграция ($old_mode → parallel) — доделываю"
    elif [ "$old_mode" = parallel ]; then
        log "Уже режим parallel — миграция не нужна"; return 0
    fi
    # При ПОВТОРЕ имена старых интерфейсов брать из services.env нельзя: он уже
    # перезаписан, old_if совпал бы с new_if, ветка переименования пропустилась
    # бы целиком — а прогон всё равно дошёл бы до «✅ Миграция завершена».
    # Поэтому на этот случай они лежат в самой метке.
    local old_az_iface="$AZ_IFACE" old_vpn_iface="$VPN_IFACE"
    if [ "$resumed" = 1 ]; then
        old_az_iface="${MARK_AZ_IFACE:-$old_az_iface}"
        old_vpn_iface="${MARK_VPN_IFACE:-$old_vpn_iface}"
    fi
    local old_az_sub="$AZ_SUBNET" old_vpn_sub="$VPN_SUBNET"
    if [ "$resumed" = 1 ]; then
        old_az_sub="${MARK_AZ_SUBNET:-$old_az_sub}"
        old_vpn_sub="${MARK_VPN_SUBNET:-$old_vpn_sub}"
    fi
    log "Миграция $old_mode → parallel…"

    # Метку кладём ДО первой необратимой записи, иначе смысла в ней нет.
    mkdir -p "$(dirname "$MIGRATE_MARK")"
    # Кладём всё, что понадобится повтору и чего он уже не найдёт в
    # services.env после первой же записи.
    {
        printf 'MARK_MODE=%s\n' "$old_mode"
        # Именно old_*, а не текущие значения. На ПОВТОРЕ services.env уже
        # перезаписан, и $AZ_IFACE там — новое имя: метка переписывалась
        # мигрированными именами, и второе прерывание стирало единственный
        # след незавершённости. Дальше сервер оставался наполовину
        # мигрированным и объявленным здоровым, а штатный путь починки
        # закрывался навсегда. old_* восстановлены из метки выше — там же,
        # где это уже делается для режима.
        printf 'MARK_AZ_IFACE=%s\n' "$old_az_iface"
        printf 'MARK_VPN_IFACE=%s\n' "$old_vpn_iface"
        printf 'MARK_AZ_SUBNET=%s\n' "$old_az_sub"
        printf 'MARK_VPN_SUBNET=%s\n' "$old_vpn_sub"
    } > "$MIGRATE_MARK"

    # новый план (интерфейсы/подсети/рандомные порты); закреплённые 51xxx/52xxx
    # отбрасываются внутри plan_services
    plan_services
    write_services

    # серверные конфиги: перенести на новые имена, переписать Address/ListenPort,
    # перенумеровать peer AllowedIPs при смене подсети (последний октет сохраняется)
    local pairs=("$old_az_iface:$AZ_IFACE:$old_az_sub:$AZ_SUBNET:$AZ_PORT"
                 "$old_vpn_iface:$VPN_IFACE:$old_vpn_sub:$VPN_SUBNET:$VPN_PORT")
    local p old_if new_if old_sub new_sub port oc nc
    for p in "${pairs[@]}"; do
        IFS=: read -r old_if new_if old_sub new_sub port <<< "$p"
        oc="$AWG_DIR/${old_if}.conf"; nc="$AWG_DIR/${new_if}.conf"
        if [ "$old_if" != "$new_if" ]; then
            systemctl disable --now "awg-quick@${old_if}" 2>/dev/null || true
            ip link del "$old_if" 2>/dev/null || true
            [ -f "$oc" ] && mv "$oc" "$nc"
        fi
        [ -f "$nc" ] || { err "нет $nc — пропускаю $new_if"; continue; }
        sed -i -E "s|^Address = .*|Address = ${new_sub}.1/24|; s|^ListenPort = .*|ListenPort = ${port}|" "$nc"
        [ "$old_sub" != "$new_sub" ] && _renumber_server_peers "$nc" "$old_sub" "$new_sub"
    done

    # replace-режим гасил ванильный WG — возвращаем к жизни
    if [ "$old_mode" = replace ]; then
        for s in wg-quick@antizapret wg-quick@vpn; do
            systemctl enable --now "$s" 2>/dev/null && log "включён ванильный $s" || true
        done
    fi

    # keep-режим удалял из up.sh редирект 52xxx→51xxx (порты отбирались под AWG)
    # и добавлял ACCEPT 52xxx — возвращаем ваниль в исходное состояние
    if [ "$old_mode" = keep ]; then
        local up=/root/antizapret/up.sh difc
        # `|| true`: статус подстановки — это статус всего конвейера, и под
        # pipefail он приезжает от ip (rc=2 на хосте без маршрута по умолчанию)
        # или от grep без совпадения. set -e убивал do_migrate прямо здесь —
        # уже ПОСЛЕ того, как конфиги переименованы и в services.env лёг
        # MODE=parallel. Повторный --migrate после этого коротит на «уже
        # parallel», и ванильный редирект не вернётся никогда. Пустой difc
        # законен: ветка `if [ -n "$difc" ]` ниже написана ровно на него.
        difc="$(ip route get 1.2.3.4 2>/dev/null | grep -oP 'dev \K\S+' || true)"
        if [ -f "$up" ] && ! grep -q 'dport 52443 -j REDIRECT' "$up"; then
            # якорь — родной комментарий ванили (legacy-патч удалял только iptables-строки).
            # Вставка после якоря вида '/dport 580/a' НЕЛЬЗЯ: она попадает внутрь
            # блока if WIREGUARD_BACKUP, а у ванили редирект 52xxx безусловный.
            if grep -q '^# AmneziaWG redirection ports to WireGuard' "$up"; then
                sed -i '/^# AmneziaWG redirection ports to WireGuard/a iptables -w -t nat -A PREROUTING -i $DEFAULT_INTERFACE -p udp --dport 52080 -j REDIRECT --to-ports 51080\niptables -w -t nat -A PREROUTING -i $DEFAULT_INTERFACE -p udp --dport 52443 -j REDIRECT --to-ports 51443' "$up" \
                    && log "up.sh: восстановлен ванильный редирект 52xxx→51xxx"
            else
                err "якорь для редиректа 52xxx в up.sh не найден — файл восстановится при следующем полном обновлении AntiZapret"
            fi
        fi
        sed -i '/dport 52443 -j ACCEPT/d;/dport 52080 -j ACCEPT/d' "$up" 2>/dev/null || true
        # живые правила: вернуть редирект, убрать наши ACCEPT
        if [ -n "$difc" ]; then
            for pp in "52080:51080" "52443:51443"; do
                iptables -w -t nat -C PREROUTING -i "$difc" -p udp --dport "${pp%%:*}" -j REDIRECT --to-ports "${pp##*:}" 2>/dev/null \
                    || iptables -w -t nat -A PREROUTING -i "$difc" -p udp --dport "${pp%%:*}" -j REDIRECT --to-ports "${pp##*:}" 2>/dev/null || true
            done
        fi
        for pp in 52443 52080; do
            iptables -w -D INPUT -p udp --dport "$pp" -j ACCEPT 2>/dev/null || true
        done
        log "живой iptables: редирект 52xxx возвращён ванили"
    fi

    switch_services
    _rewrite_client_confs antizapret "$old_az_sub" "$AZ_SUBNET" "$AZ_PORT"
    _rewrite_client_confs vpn        "$old_vpn_sub" "$VPN_SUBNET" "$VPN_PORT"

    echo
    # Снимаем последним шагом: до этой строки операция считается незавершённой.
    rm -f "$MIGRATE_MARK"

    log "✅ Миграция завершена. ВАЖНО: всем клиентам AmneziaWG нужно раздать"
    log "   обновлённые конфиги/QR из $DATA_DIR/clients/ —"
    if [ "$old_mode" = keep ]; then
        log "   изменился порт Endpoint (ключи и IP прежние)."
    else
        log "   изменились порт Endpoint и туннельный IP (ключи прежние)."
    fi
    log "   Порты: antizapret=$AZ_PORT vpn=$VPN_PORT"
}
