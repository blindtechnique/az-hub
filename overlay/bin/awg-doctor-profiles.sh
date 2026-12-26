#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Модуль awg-doctor.sh. Проверки ключей, профилей и соответствия действующим настройкам.

# ── ключи и пиры ────────────────────────────────────────────────────────────
# Приватный ключ клиента есть ТОЛЬКО в его конфиге, публичный — в [Peer]
# серверного. Пара пишется не атомарно (три отдельные записи в add_client, две
# в del_client), поэтому расхождение достижимо обрывом, а не только переносом.
# Сверка идёт по КЛЮЧУ, а не по адресу: next_ip переиспользует освободившиеся
# адреса, и сверка по AllowedIPs дала бы ложное зелёное.
# ── застрявшие параметры 3.0 ────────────────────────────────────────────────
# Сверка файла с файлом, без демона: если профиль не объявляет header
# protection, а рядом с конфигом лежит .v3 с ключом, значит .v3 остался от
# прежнего профиля. Датапас применит его на ExecStartPost, и сервер разойдётся
# со всеми выданными конфигами.
check_v3_stale() {  # check_v3_stale <путь .v3> <объявлена ли в профиле> <пресет>
    local v3f="$1" want="$2" preset="$3"
    [ -f "$v3f" ] || return 0
    grep -q '^header_protection_key=' "$v3f" 2>/dev/null || return 0
    if [ "$want" = 1 ]; then
        # Раньше здесь стоял безусловный возврат: наличие ключа считалось
        # доказательством. Но CONSISTENCY.md обещает сверку ЗНАЧЕНИЙ, и цена
        # расхождения высшая: сервер и выданные конфиги шифруют заголовки
        # РАЗНЫМИ ключами, поэтому не проходит ни один хендшейк — слой 3.0
        # отказывает целиком. Доктор при этом печатал «header protection
        # применена», то есть самый разрушительный исход был зелёным.
        local want_hpk got_hpk
        # shellcheck disable=SC1090
        want_hpk="$( . "$AWG_DIR/obfuscation3.env" 2>/dev/null || true; printf '%s' "${AWG_HPK_HEX:-}" )"
        got_hpk="$(sed -n 's/^header_protection_key=//p' "$v3f" 2>/dev/null | head -1)"
        if [ -n "$want_hpk" ] && [ -n "$got_hpk" ] && [ "$want_hpk" != "$got_hpk" ]; then
            bad "$v3f: ключ header protection не тот, что в профиле" \
                "сервер и клиенты шифруют заголовки разными ключами — не подключится никто; awg-obfuscation --v3 --reapply"
        fi
        return 0
    fi
    bad "$v3f содержит header_protection_key, а профиль $preset его не объявляет" \
        "файл остался от прежнего профиля — примени текущий заново: awg-obfuscation --v3 --reapply"
}

# ── MTU в выданных конфигах ─────────────────────────────────────────────────
# Для обычных клиентов regen-all MTU не меняет, поэтому после
# смены MTU выданные конфиги молча остаются на прежнем. Вред тише, чем у порта:
# соединение встаёт, мелкие запросы ходят, а крупные пакеты пропадают.
check_client_mtu() {  # check_client_mtu <объявленный MTU> <каталог> <метка>
    local want="$1" cldir="$2" label="$3" f got n=0 diff_n=0 sample=""
    [ -n "$want" ] || return 0            # не объявлен — сравнивать не с чем
    [ -d "$cldir" ] || return 0
    for f in "$cldir"/*-am.conf; do
        [ -f "$f" ] || continue
        got="$(sed -n 's/^MTU *= *//p' "$f" 2>/dev/null | head -1 || true)"
        local preset
        preset="$(sed -nE 's/^[[:space:]]*# awg-client-preset = test([abc])[[:space:]]*$/\1/p' "$f")"
        if [ -n "$preset" ]; then
            if [ "$got" != 1280 ]; then
                case "$preset" in
                    a) preset="Имитация QUIC" ;;
                    b) preset="Имитация DNS" ;;
                    c) preset="Случайный пакет" ;;
                esac
                warn "$label: $preset $(basename "$f"), ожидался MTU 1280" \
                     "выполни awg-client regen-all и заново импортируй профиль"
            fi
            continue
        fi
        [ -n "$got" ] || continue         # в конфиге нет MTU — не наш случай
        n=$((n + 1))
        [ "$got" = "$want" ] && continue
        diff_n=$((diff_n + 1))
        [ -n "$sample" ] || sample="$(basename "$f") → $got"
    done
    [ "$n" = 0 ] && return 0
    if [ "$diff_n" = 0 ]; then
        ok "$label: у всех $n конфигов MTU $want"
    else
        warn "$label: у $diff_n из $n конфигов другой MTU ($sample), объявлен $want" \
             "мелкие запросы ходят, крупные пропадают — раздай конфиги заново, regen-all MTU не меняет"
    fi
}

# ── живой интерфейс против конфига ──────────────────────────────────────────
# check_peers сверяет файлы между собой. Здесь — файл против ЯДРА: на диске
# может быть всё согласовано, а интерфейс поднят из прежнего состояния. Так
# выглядит «конфиг переписали, а awg setconf не сделали», и именно это остаётся
# после восстановления, убитого между копированием файлов и перезапуском.
check_live() {  # check_live <имя интерфейса> <серверный конфиг>
    local i="$1" conf="$2"
    [ -f "$conf" ] || return 0
    command -v awg >/dev/null 2>&1 || return 0
    ip link show "$i" >/dev/null 2>&1 || return 0   # не поднят — сказала check_iface

    local live_pub disk_priv disk_pub
    live_pub="$(awg show "$i" public-key 2>/dev/null || true)"
    disk_priv="$(sed -n 's/^PrivateKey *= *//p' "$conf" 2>/dev/null | head -1 || true)"
    disk_pub=""
    [ -n "$disk_priv" ] && disk_pub="$(printf '%s' "$disk_priv" | awg pubkey 2>/dev/null || true)"
    if [ -n "$live_pub" ] && [ -n "$disk_pub" ]; then
        if [ "$live_pub" = "$disk_pub" ]; then
            ok "$i: публичный ключ интерфейса совпадает с конфигом"
        else
            bad "$i: интерфейс работает по ДРУГОМУ ключу, чем в $conf" \
                "конфиг переписан, а интерфейс не перезапущен — клиенты по нему не сойдутся"
        fi
    fi

    local live_peers conf_peers p n_only_conf=0 n_only_live=0
    live_peers="$(awg show "$i" peers 2>/dev/null | tr '\n' ' ' || true)"
    conf_peers="$(sed -n 's/^PublicKey *= *//p' "$conf" 2>/dev/null | tr '\n' ' ' || true)"
    for p in $conf_peers; do
        case " $live_peers " in
            *" $p "*) ;;
            *) n_only_conf=$((n_only_conf + 1)) ;;
        esac
    done
    for p in $live_peers; do
        case " $conf_peers " in
            *" $p "*) ;;
            *) n_only_live=$((n_only_live + 1)) ;;
        esac
    done
    if [ "$n_only_conf" != 0 ]; then
        bad "$i: $n_only_conf пиров есть в конфиге, но не загружены в интерфейс" \
            "эти клиенты не подключатся до перезапуска: systemctl restart на юните слоя"
    fi
    if [ "$n_only_live" != 0 ]; then
        warn "$i: $n_only_live пиров загружены в интерфейс, но их нет в конфиге" \
             "доступ переживёт только до перезапуска — добавь их в конфиг или убери"
    fi
    [ "$n_only_conf" = 0 ] && [ "$n_only_live" = 0 ] && [ -n "$conf_peers$live_peers" ] \
        && ok "$i: пиры в ядре и в конфиге совпадают"
    return 0
}

check_awg2_profile() {  # check_awg2_profile <интерфейс> <серверный конфиг>
    local i="$1" conf="$2" verifier result
    [ -s "$AWG_DIR/obfuscation.env" ] && [ -s "$conf" ] || return 0
    command -v awg >/dev/null 2>&1 || return 0
    ip link show "$i" >/dev/null 2>&1 || return 0
    verifier="$(dirname "$(readlink -f "$0")")/awg2-verify-profile.py"
    if [ ! -f "$verifier" ]; then
        warn "$i: проверочный модуль AWG2 отсутствует" \
             "обнови код слоя; профиль в памяти не проверен"
        return 0
    fi
    if result="$(python3 "$verifier" "$AWG_DIR/obfuscation.env" "$conf" "$i" 2>&1)"; then
        ok "$i: профиль AWG2, ключи, пиры и порт совпадают с живым интерфейсом"
    else
        bad "$i: AWG2 не прошёл сверку профиля/ключей/пиров/порта" "$result"
    fi
    return 0
}

# ── копия параметров для датапаса ───────────────────────────────────────────
# <iface>.env пишет установщик, а читает датапас, поднимая интерфейс. Если она
# разошлась с services.env, датапас настроит интерфейс по своей копии, а весь
# остальной проект будет считать иначе — и никто об этом не скажет.
check_iface_env() {  # check_iface_env <иф> <подсеть> <порт> <mtu> <wan>
    local i="$1" want_sub="$2" want_port="$3" want_mtu="$4" want_wan="$5"
    local f="$AWG_DIR/${i}.env" got nat
    if [ ! -f "$f" ]; then
        # Раньше здесь стоял молчаливый возврат с объяснением «нет файла —
        # датапас и не работает». Объяснение было неверным: датапас стартует,
        # просто теряет параметры интерфейса. Уровень здесь ниже, чем в awg3:
        # NAT у этого датапаса выключен по умолчанию, за него отвечает ваниль,
        # поэтому связность обычно сохраняется — но файл всё равно пропал.
        if [ -f "$AWG_DIR/${i}.conf" ]; then
            warn "$i: нет $f — датапас не узнает подсеть и порт" \
                 "параметры интерфейса потеряны; пересоздаётся полным прогоном установщика"
        fi
        return 0
    fi
    _fld() { sed -n "s/^$1=//p" "$f" 2>/dev/null | head -1 || true; }
    nat="$(_fld NAT)"

    got="$(_fld SUBNET)"
    if [ -n "$got" ] && [ -n "$want_sub" ] && [ "$got" != "${want_sub}.0/24" ]; then
        if [ "${nat:-0}" = 1 ]; then
            bad "$i: в $f подсеть $got, а объявлена ${want_sub}.0/24" \
                "MASQUERADE встанет на чужой диапазон — клиенты подключатся, интернета не увидят"
        else
            warn "$i: в $f подсеть $got, а объявлена ${want_sub}.0/24" \
                 "сейчас копия инертна (NAT=0, за него отвечает ваниль), но она устарела"
        fi
    fi

    got="$(_fld PORT)"
    if [ -n "$got" ] && [ -n "$want_port" ] && [ "$got" != "$want_port" ]; then
        bad "$i: в $f порт $got, а объявлен $want_port" \
            "интерфейс слушает не там, куда стучатся выданные конфиги"
    fi

    got="$(_fld MTU)"
    if [ -n "$got" ] && [ -n "$want_mtu" ] && [ "$got" != "$want_mtu" ]; then
        warn "$i: в $f MTU $got, а объявлен $want_mtu" \
             "интерфейс поднимется с чужим MTU — крупные пакеты будут пропадать"
    fi

    got="$(_fld WAN)"
    if [ -n "$got" ] && [ -n "$want_wan" ] && [ "$got" != "$want_wan" ]; then
        bad "$i: в $f внешний интерфейс $got, а объявлен $want_wan" \
            "MASQUERADE встанет на чужой выход — трафик клиентов наружу не пойдёт"
    fi
    return 0
}

# ── план против того, что лежит на диске ────────────────────────────────────
# LAYER2/LAYER3 читаются с умолчанием, поэтому обрезанный services.env
# объявляет слой выключенным — и все проверки по нему пропускаются молча, а
# внизу печатается «проблем не найдено». Сверка чисто файловая: «слой выключен,
# а его файлы на месте» доказывается двумя файлами и законного прочтения не
# имеет — либо план неполон, либо слой сняли не до конца.
check_plan() {  # check_plan <включён ли> <имя интерфейса> <каталог клиентов> <метка>
    local on="$1" iface="$2" cldir="$3" label="$4" what=""
    [ "$on" = 1 ] && return 0
    [ -f "$AWG_DIR/${iface}.conf" ] && what="$what конфиг"
    [ -f "$AWG_DIR/${iface}.env" ] && what="$what .env"
    [ -f "$AWG_DIR/${iface}.v3" ] && what="$what .v3"
    [ -n "$(ls -A "$cldir" 2>/dev/null || true)" ] && what="$what каталог клиентов"
    [ -n "$what" ] || return 0
    # Шапка печатается только при находке — как у check_marks. Иначе пустой
    # раздел висел бы на каждом исправном сервере.
    [ "${_plan_head:-0}" = 1 ] || { head_ "План против диска"; _plan_head=1; }
    bad "$label: слой объявлен выключенным, но его файлы на месте —$what" \
        "по нему не делается НИ ОДНА проверка: либо services.env неполон, либо слой сняли не до конца"
}

check_peers() {  # check_peers <серверный конфиг> <каталог клиентов> <метка>
    local conf="$1" cldir="$2" label="$3"
    [ -f "$conf" ] || return 0
    [ -d "$cldir" ] || return 0
    command -v awg >/dev/null 2>&1 || { warn "$label: нет awg — пары ключей не сверялись"; return 0; }

    local srv_priv srv_pub peers f cpriv cpub addr
    srv_priv="$(sed -n 's/^PrivateKey *= *//p' "$conf" 2>/dev/null | head -1 || true)"
    srv_pub=""
    [ -n "$srv_priv" ] && srv_pub="$(printf '%s' "$srv_priv" | awg pubkey 2>/dev/null || true)"
    peers="$(sed -n 's/^PublicKey *= *//p' "$conf" 2>/dev/null | tr '\n' ' ' || true)"

    local n=0 lost=0 lost_s="" wrongsrv=0 wrongsrv_s="" seen="" dup=0 dup_s="" matched=""
    for f in "$cldir"/*-am.conf; do
        [ -f "$f" ] || continue
        cpriv="$(sed -n 's/^PrivateKey *= *//p' "$f" 2>/dev/null | head -1 || true)"
        [ -n "$cpriv" ] || continue          # чужой файл — не наш формат
        cpub="$(printf '%s' "$cpriv" | awg pubkey 2>/dev/null || true)"
        [ -n "$cpub" ] || continue           # ключ не выводится — молчим, доказать нечем
        n=$((n + 1))
        case " $peers " in
            *" $cpub "*) matched="$matched $cpub" ;;
            *) lost=$((lost + 1)); [ -n "$lost_s" ] || lost_s="$(basename "$f")" ;;
        esac
        # Ключ сервера в [Peer] клиента: несовпадение делает handshake
        # невозможным, и законного состояния у него нет.
        if [ -n "$srv_pub" ]; then
            local cs
            cs="$(sed -n 's/^PublicKey *= *//p' "$f" 2>/dev/null | head -1 || true)"
            if [ -n "$cs" ] && [ "$cs" != "$srv_pub" ]; then
                wrongsrv=$((wrongsrv + 1))
                [ -n "$wrongsrv_s" ] || wrongsrv_s="$(basename "$f")"
            fi
        fi
        addr="$(sed -n 's/^Address *= *//p' "$f" 2>/dev/null | head -1 || true)"
        addr="${addr%%,*}"
        if [ -n "$addr" ]; then
            case " $seen " in
                *" $addr "*) dup=$((dup + 1)); [ -n "$dup_s" ] || dup_s="$addr" ;;
                *) seen="$seen $addr" ;;
            esac
        fi
    done
    # Ноль клиентских файлов — НЕ повод молчать: если в конфиге есть пиры, это
    # и есть худший случай. Поэтому ранний возврат снят, а отчёты о клиентах
    # просто пропускаются, когда клиентов нет.
    if [ "$n" != 0 ]; then
    if [ "$lost" = 0 ]; then
        ok "$label: все $n клиентов есть среди пиров сервера"
    else
        bad "$label: у $lost из $n клиентов ключа нет среди пиров ($lost_s)" \
            "эти конфиги выданы, но сервер их не примет — заведи клиентов заново"
    fi
    if [ "$wrongsrv" != 0 ]; then
        bad "$label: у $wrongsrv из $n конфигов чужой ключ сервера ($wrongsrv_s)" \
            "handshake невозможен: ключ сервера сменился, а конфиги несут прежний"
    fi
    if [ "$dup" != 0 ]; then
        bad "$label: $dup конфигов делят адрес с другим клиентом ($dup_s)" \
            "следующий выданный клиент заберёт маршрут у работающего"
    fi
    fi
    # Пир без клиентского файла — доступ, который нельзя отозвать по имени.
    local p orphan=0
    for p in $peers; do
        case " $matched " in *" $p "*) ;; *) orphan=$((orphan + 1)) ;; esac
    done
    if [ "$orphan" != 0 ] && [ "$n" = 0 ]; then
        # Пустой каталог при непустом конфиге: у людей на руках рабочие
        # конфиги, сервер их принимает, а владелец не видит ни одного имени.
        # «Пир мог быть заведён руками» объясняет одну-две штуки, но не это.
        bad "$label: в конфиге $orphan пиров, а клиентских файлов нет ни одного" \
            "доступ у людей на руках, отозвать его по имени нечем — так выглядит восстановление из архива без клиентских ключей"
    elif [ "$orphan" != 0 ]; then
        warn "$label: $orphan пиров без клиентского файла — доступ есть, отозвать по имени нечем"
    fi
}
