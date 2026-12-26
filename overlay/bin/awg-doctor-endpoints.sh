#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Модуль awg-doctor.sh. Сверка хостов и портов в настройках, интерфейсах и выданных файлах.

# ── инвариант портов ────────────────────────────────────────────────────────
# Порт живёт в трёх местах сразу: в services.env (объявленный), в серверном
# конфиге (ListenPort) и в каждом выданном клиенте (Endpoint). Разъехаться они
# могут молча: правка конфига руками, оборванная миграция, перенос сервера. И
# тогда «порт не слушается» — это следствие, а не причина, а лечится оно
# переизданием клиентских конфигов, а не перезапуском сервиса.
# Порт годен, если это число из 1..65535. Вынесено, потому что сравнивать
# приходится в трёх местах, и `[ "$p" -gt 0 ]` на нечисле ещё и ругается.
valid_port() {
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

# Порт в Endpoint у выданных конфигов. Проверяется САМ ПО СЕБЕ, без сверки с
# объявленным: значение вне 1..65535 недействительно всегда и доказывается
# одним файлом. Раньше этот осмотр выключался ранним выходом из check_ports —
# то есть ровно там, где поломка гарантирована.
check_client_ports() {  # check_client_ports <каталог клиентов> <метка>
    local cldir="$1" label="$2" f ep p n=0 bad_n=0 sample=""
    [ -d "$cldir" ] || return 0
    for f in "$cldir"/*-am.conf; do
        [ -f "$f" ] || continue
        ep="$(sed -n 's/^Endpoint *= *//p' "$f" 2>/dev/null | head -1 || true)"
        [ -n "$ep" ] || continue
        p="${ep##*:}"
        n=$((n + 1))
        valid_port "$p" && continue
        bad_n=$((bad_n + 1))
        [ -n "$sample" ] || sample="$(basename "$f") → $ep"
    done
    [ "$bad_n" = 0 ] && return 0
    bad "$label: у $bad_n из $n конфигов недействительный порт ($sample)" \
        "такой конфиг не подключится никогда — переиздай клиентов после того, как порт будет объявлен"
}

check_ports() {  # check_ports <имя> <объявленный порт> <каталог клиентов> <имя переменной>
    local iface="$1" want="$2" cldir="$3" var="${4:-}"
    local conf="$AWG_DIR/${iface}.conf" got n=0 bad_n=0 sample=""
    # ДО раннего выхода: недействительный порт у клиента доказывается одним
    # файлом, и объявленное значение для этого не нужно.
    check_client_ports "$cldir" "$iface"
    if ! valid_port "$want"; then
        # «Переменной нет вовсе» и «переменная есть, но пуста или ноль» — разные
        # диагнозы. Первое бывает на установке прежних версий, доказать по нему
        # нечего. Второе — сломанный план: слой объявлен включённым, а порта у
        # него нет, и клиенты выписываются с нулевым или чужим портом.
        # [ -f ] перед grep обязателен: с пустым путём grep читает stdin и
        # прогон повисает молча — в стенде SERVICES может быть не задан.
        if [ -n "$var" ] && [ -f "${SERVICES:-}" ] && grep -q "^${var}=" "$SERVICES"; then
            bad "$iface: в services.env $var пуст или недействителен ($want)" \
                "клиенты выписываются с негодным портом — задай порт и переиздай их"
        else
            warn "порт $iface не объявлен в services.env"
        fi
        return
    fi

    got="$(sed -n 's/^ListenPort *= *//p' "$conf" 2>/dev/null | head -1 || true)"
    if [ -z "$got" ]; then
        bad "$conf: нет ListenPort — интерфейс не поднимется"
    elif [ "$got" != "$want" ]; then
        bad "$iface: в services.env порт $want, в конфиге $got" \
            "клиенты стучатся по одному из них, сервер слушает другой"
    else
        ok "$iface: порт в конфиге совпадает с объявленным ($want)"
    fi

    [ -d "$cldir" ] || return 0
    local f ep
    for f in "$cldir"/*-am.conf; do
        [ -f "$f" ] || continue
        n=$((n + 1))
        # Endpoint = host:port — порт это хвост после последнего двоеточия,
        # так что IPv6-адрес в скобках он тоже переживёт.
        ep="$(sed -n 's/^Endpoint *= *//p' "$f" 2>/dev/null | head -1 || true)"
        ep="${ep##*:}"
        [ -n "$ep" ] && [ "$ep" != "$want" ] && {
            bad_n=$((bad_n + 1))
            [ -n "$sample" ] || sample="$(basename "$f") → $ep"
        }
    done
    if [ "$n" = 0 ]; then
        :
    elif [ "$bad_n" = 0 ]; then
        ok "$iface: у всех $n выданных конфигов Endpoint на порт $want"
    else
        bad "$iface: у $bad_n из $n конфигов Endpoint на чужой порт ($sample)" \
            "этим клиентам нужно раздать конфиги заново — перезапуск не поможет"
    fi
}

# ── хост в выданных конфигах ────────────────────────────────────────────────
# Ранее выданные конфиги могут намеренно остаться на старом домене.
ep_host() {  # ep_host <строка Endpoint без имени поля>
    local e="$1"
    case "$e" in
        "[""$"*|"["*) e="${e#[}"; printf '%s' "${e%%]*}"; return ;;
    esac
    # хост — всё до ПОСЛЕДНЕГО двоеточия; без двоеточий вся строка (битый
    # Endpoint без порта тоже надо увидеть, а не молча принять за хост)
    case "$e" in
        *:*) printf '%s' "${e%:*}" ;;
        *)   printf '%s' "$e" ;;
    esac
}
# Скобки снимаются с ОБЕИХ сторон: ep_host отдаёт адрес уже без них, а
# объявленное значение может быть записано и так, и так — иначе одна и та
# же машина выглядела бы расхождением сама с собой.
norm_host() { printf '%s' "$1" | tr 'A-Z' 'a-z' | sed 's/\.$//; s/^\[//; s/\]$//'; }

check_client_hosts() {  # check_client_hosts <объявленный хост> <каталог> <метка>
    local cldir="$2" label="$3" f raw h n=0 diff_n=0 sample="" broken=0
    local want; want="$(norm_host "$1")"
    [ -d "$cldir" ] || return 0
    for f in "$cldir"/*-am.conf; do
        [ -f "$f" ] || continue
        raw="$(sed -n 's/^Endpoint *= *//p' "$f" 2>/dev/null | head -1 || true)"
        [ -n "$raw" ] || continue          # нет Endpoint — не наш файл
        h="$(norm_host "$(ep_host "$raw")")"
        if [ -z "$h" ]; then
            bad "$(basename "$f"): в Endpoint нет адреса сервера ($raw)" \
                "этот конфиг не подключится ни при каких настройках"
            broken=$((broken + 1))
            continue
        fi
        n=$((n + 1))
        [ -n "$want" ] || continue          # объявленного нет — сравнивать не с чем
        if [ "$h" != "$want" ]; then
            diff_n=$((diff_n + 1))
            [ -n "$sample" ] || sample="$(basename "$f") → $h"
        fi
    done
    [ "$n" = 0 ] && return 0
    if [ -z "$want" ]; then
        [ "$broken" = 0 ] && return 0
        return 0
    fi
    if [ "$diff_n" = 0 ]; then
        ok "$label: у всех $n конфигов Endpoint на $want"
    else
        warn "$label: $diff_n из $n конфигов выданы на другой адрес ($sample), объявлен $want"
        warn "  если старый адрес недоступен, обновите файлы через install.sh --endpoints и раздайте их заново — regen-all адрес не меняет"
    fi
}
