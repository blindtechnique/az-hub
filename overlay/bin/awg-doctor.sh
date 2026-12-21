#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# awg-doctor.sh — самопроверка слоя AmneziaWG поверх AntiZapret.
#
#   awg-doctor              # быстрые проверки (секунды)
#   awg-doctor --deep       # + локальный handshake временного клиента
#   awg-doctor --json       # машинно-читаемо (для бота)
#   awg-doctor --vless-only # только необязательный VLESS
#   awg-doctor --deep --vless-domain example.org  # укажите домен из своего списка Fake IP
#
# Зачем: обычная беда — «клиент не подключается», а причина где-то между
# профилем обфускации, портом, NAT ванили и MTU. Скрипт проходит цепочку
# сверху вниз и говорит, на каком звене рвётся.
#
# --strict возвращает ненулевой код при ошибках или пропуске глубокой проверки.
# --deep создаёт и затем удаляет временного пира и network namespace.
# Проверяет локальный handshake, не DNS/скорость интернета и не путь от оператора.
set -uo pipefail

AWG_DIR=/etc/amnezia/amneziawg
SERVICES="$AWG_DIR/services.env"
DEST=/opt/antizapret-awg
DATA="$DEST"
if [ -f "$DEST/.state-v1" ]; then DATA=/var/lib/az-hub/state; fi
DEEP=0; JSON=0; STRICT=0
VL_ONLY=0; VL_DOMAIN=""

while [ $# -gt 0 ]; do
    case "$1" in
        --strict) STRICT=1; shift ;;
        --deep) DEEP=1; shift ;;
        --json) JSON=1; shift ;;
        --vless-only) VL_ONLY=1; shift ;;
        --vless-domain) [[ -n ${2:-} ]] || exit 2; VL_DOMAIN=$2; shift 2 ;;
        # Справка — это шапка файла, а не диапазон строк: жёсткие номера не
        # знают, где она кончилась, и ошибаются молча в обе стороны.
        -h|--help) awk 'NR==1||/^# *SPDX-/{next} /^#/{sub(/^# ?/,"");print;next} {exit}' "$0"; exit 0 ;;
        *) echo "Неизвестный флаг: $1" >&2; exit 2 ;;
    esac
done

PROBLEMS=0
declare -a REPORT=()

ok()   { REPORT+=("OK|$1"); [ "$JSON" = 1 ] || printf '  \033[1;32m✓\033[0m %s\n' "$1"; }
# Второй аргумент — объяснение: что именно это значит и что делать. Раньше он
# принимался и молча выбрасывался, хотя пять вызовов в этом файле его передают.
# В REPORT клеится к той же строке через тире: бот разбирает отчёт по трём
# известным префиксам, и новый статус сломал бы ему разметку.
bad()  {
    local m="$1"
    [ $# -gt 1 ] && m="$1 — $2"
    REPORT+=("FAIL|$m"); PROBLEMS=$((PROBLEMS+1))
    if [ "$JSON" != 1 ]; then
        printf '  \033[1;31m✗\033[0m %s\n' "$1"
        [ $# -gt 1 ] && printf '      %s\n' "$2"
    fi
    return 0
}
warn() {
    local m="$1"
    [ $# -gt 1 ] && m="$1 — $2"
    REPORT+=("WARN|$m")
    if [ "$JSON" != 1 ]; then
        printf '  \033[1;33m!\033[0m %s\n' "$1"
        [ $# -gt 1 ] && printf '      %s\n' "$2"
    fi
    return 0
}
# заголовок секции попадает и в JSON: бот рисует по нему структуру,
# иначе в чат приезжает плоская простыня без разделов
head_() { REPORT+=("SECTION|$1"); [ "$JSON" = 1 ] || printf '\n\033[1m%s\033[0m\n' "$1"; }

check_vless() {
    local ctl=/usr/local/bin/az-vless result status text
    head_ "VLESS Reality"
    if [[ ! -x $ctl || ! -f /etc/antizapret-vless/state.json ]]; then
        if [[ -e $ctl || -L $ctl || -e /opt/antizapret-vless/current || -L /opt/antizapret-vless/current ||
              -e /etc/systemd/system/az-vless.service || -e /etc/systemd/system/az-vless-xhttp.socket ||
              -e /etc/antizapret-vless/pending.json ]]; then
            bad "Неполная установка VLESS. Проверьте az-vless и state.json"
        else
            info "Не установлен, модуль необязателен"
        fi
        return
    fi
    # Only display known fields. Raw stderr, links and credentials stay local.
    local impl
    impl="$(dirname "$(readlink -f "$0")")/awg-doctor-vless.py"
    [ -f "$impl" ] || impl="$DEST/awg-doctor-vless.py"
    if ! result=$(python3 -IB "$impl" "$ctl" "$VL_DOMAIN" 2>/dev/null); then
        bad "Не удалось прочитать диагностику VLESS. Выполните az-vless doctor"
        return
    fi
    while IFS='|' read -r status text; do
        case "$status" in
            OK) ok "$text" ;;
            WARN) warn "$text" ;;
            FAIL) bad "$text" ;;
            INFO) info "$text" ;;
            SECTION) head_ "$text" ;;
            *) bad "Нет результата диагностики VLESS" ;;
        esac
    done <<<"$result"
}

info() { REPORT+=("INFO|$1"); [ "$JSON" = 1 ] || printf '  · %s\n' "$1"; }

finish_report() {
    # ── вывод ───────────────────────────────────────────────────────────────────
    if [ "$JSON" = 1 ]; then
        printf '{"problems": %d, "checks": [' "$PROBLEMS"
        first=1
        for r in "${REPORT[@]}"; do
            st="${r%%|*}"; msg="${r#*|}"
            [ "$first" = 1 ] || printf ','
            first=0
            printf '{"status":"%s","text":"%s"}' "$st" "$(printf '%s' "$msg" | sed 's/"/\\"/g')"
        done
        printf ']}\n'
    else
        echo
        if [ "$PROBLEMS" = 0 ]; then
            printf '\033[1;32mПроверка завершена: проблем не найдено\033[0m\n'
        else
            printf '\033[1;31mПроверка завершена: проблем — %d\033[0m\n' "$PROBLEMS"
        fi
    fi
    if [ "$STRICT" = 1 ] && [ "$PROBLEMS" -ne 0 ]; then exit 1; fi
    exit 0
}

if [ "$VL_ONLY" = 1 ]; then check_vless; finish_report; fi

# ── оборванные операции ─────────────────────────────────────────────────────
# Стоит ПЕРЕД требованием services.env: операция, убитая до копирования этого
# файла, иначе выглядела бы как «слой не установлен», и метка, объясняющая
# происходящее, не показалась бы никогда.
# Именована и закрыта `}` на своей строке — стенд вырезает её из файла sed-ом,
# как check_ports в tests/test_ports.sh.
check_marks() {
    local m found=0
    for m in "$AWG_DIR/.restore-in-progress" "$AWG_DIR/.migrate-in-progress"; do
        [ -f "$m" ] || continue
        [ "$found" = 1 ] || head_ "Оборванные операции"
        found=1
        MARK_STARTED=""; MARK_ARCHIVE=""; MARK_MODE=""
        # shellcheck disable=SC1090
        . "$m" 2>/dev/null || true
        case "$m" in
            *restore*)
                bad "восстановление не доведено до конца (начато ${MARK_STARTED:-?})"
                warn "файлы могли обновиться, а сервисы остаться на прежних —"
                warn "если сервер уже в порядке (проверки выше зелёные) — снять метку:"
                warn "    rm -f $m"
                warn "если нет — повтори: awg-backup restore ${MARK_ARCHIVE:-<архив>}"
                warn "   но учти: архив накатится ПОВЕРХ нынешнего состояния, и клиенты," \
                     "выданные после снятия бэкапа, пропадут" ;;
            *migrate*)
                bad "миграция ${MARK_MODE:-?} → parallel не доведена до конца"
                warn "повтори полный прогон установщика — он доделает начатое" ;;
        esac
    done
}
check_marks

if [ -f "$DEST/az_access.py" ] && [ -f "$DEST/az_clients.py" ]; then
    if access_health="$(python3 -IB - "$DEST" <<'PYACCESS'
import sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import az_access
if not hasattr(az_access, "doctor"):
    print("Обновите модуль проверки доступа и квот.")
    sys.exit(1)
result = az_access.doctor(Path("/"), time.time())
if result:
    print(result[1])
    sys.exit(0 if result[0] else 1)
PYACCESS
    )"; then
        if [ -n "$access_health" ]; then ok "Доступ и квоты · $access_health"; fi
    else
        warn "Доступ и квоты · ${access_health:-не удалось получить состояние сверки}"
    fi
fi

if [[ -f "$DEST/.vless-tools" && ! -e "$SERVICES" && ! -e "$DEST/.layer-branch" &&
      ! -e "$AWG_DIR/.restore-in-progress" ]]; then
    VL_ONLY=1
    check_vless
    finish_report
fi

[ -f "$SERVICES" ] || {
    echo "Слой не установлен: нет $SERVICES" >&2
    [ -f "$AWG_DIR/.restore-in-progress" ] && \
        echo "  восстановление оборвалось до копирования services.env — повтори awg-backup restore" >&2
    exit 3
}
# shellcheck disable=SC1090
. "$SERVICES"
LAYER2="${LAYER2:-1}"; LAYER3="${LAYER3:-0}"

# ── ваниль ──────────────────────────────────────────────────────────────────
head_ "Ванильный AntiZapret"
if [ -f /root/antizapret/client.sh ]; then ok "AntiZapret на месте"; else bad "нет /root/antizapret/client.sh"; fi
if systemctl is-active --quiet antizapret 2>/dev/null; then ok "antizapret.service работает"
else warn "antizapret.service не активен"; fi
if [ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" = 1 ]; then ok "IP forwarding включён"
else bad "IP forwarding выключен"; fi

# Ищем только штатные модули рядом с самим скриптом, в том числе при
# вызове через /usr/local/bin/awg-doctor. Смешивать разные установки нельзя.
load_checks() {
    local entry name file
    if ! entry="$(readlink -f -- "${BASH_SOURCE[0]}")" || [[ $entry != /* ]]; then
        bad "Не удалось определить каталог awg-doctor.sh"
        return 1
    fi
    for name in endpoints profiles kernel; do
        file="${entry%/*}/awg-doctor-$name.sh"
        # shellcheck disable=SC1090
        if [[ ! -f $file || -L $file ]] || ! . "$file" 2>/dev/null; then
            bad "Не удалось загрузить awg-doctor-$name.sh" "проверьте установку AZ Hub"
            return 1
        fi
    done
    # source пустого или оборванного между функциями файла тоже возвращает 0.
    for name in valid_port check_client_ports check_ports ep_host norm_host check_client_hosts \
            check_v3_stale check_client_mtu check_live check_awg2_profile check_iface_env check_plan check_peers \
            check_kmod kmod_generation; do
        if ! declare -F "$name" >/dev/null; then
            bad "Нет проверки $name в модулях awg-doctor" "проверьте установку AZ Hub"
            return 1
        fi
    done
}
load_checks || finish_report

# По умолчанию берём актуальный адрес AntiZapret. Свой адрес задаётся для каждой пары сервисов.
AZ_HOST="$( [ -f /root/antizapret/setup ] && . /root/antizapret/setup 2>/dev/null; printf '%s' "${WIREGUARD_HOST:-}" )"

# ── интерфейсы слоёв ────────────────────────────────────────────────────────

check_iface() {  # check_iface <имя> <порт> <слой>
    local i="$1" p="$2" layer="$3" unit
    [ "$layer" = 3 ] && unit="awg3@$i" || unit="awg-quick@$i"
    if ip link show "$i" >/dev/null 2>&1; then
        ok "$i поднят ($(ip -4 -br addr show "$i" | awk '{print $3}'))"
    else
        bad "$i отсутствует — journalctl -u $unit"
        return
    fi
    if systemctl is-active --quiet "$unit"; then ok "$unit активен"; else bad "$unit не активен"; fi
    # Поле берём с конца, а не по номеру: `ss -lunH` печатает колонку Netid не
    # на всех версиях iproute2, и «четвёртая» верна лишь в одной раскладке.
    # Локальный адрес — предпоследнее поле в любой. Так же считает busy_ports.
    # grep -q оставлен сознательно: вывод ss короткий, в буфер трубы влезает,
    # и SIGPIPE тут не случается — а файл к тому же идёт без set -e.
    # Про недействительный порт уже сказала check_ports, и сказала точнее:
    # «порт 0 не слушается» уводит перезапускать сервис, тогда как чинить надо
    # объявление порта и переиздание конфигов.
    if valid_port "$p"; then
        if ss -lunH 2>/dev/null | awk '{print $(NF-1)}' | grep -qE ":$p\$"; then ok "порт $p слушается"
        else bad "порт $p не слушается"; fi
    fi
    local peers; peers="$(awg show "$i" peers 2>/dev/null | grep -c . || true)"
    ok "$i: клиентов $peers"
}

check_plan "$LAYER2" "${AZ_IFACE:-antizapret-awg}" "$DATA/clients/antizapret" "${AZ_IFACE:-antizapret-awg}"
check_plan "$LAYER2" "${VPN_IFACE:-vpn-awg}" "$DATA/clients/vpn" "${VPN_IFACE:-vpn-awg}"
check_plan "$LAYER3" "${AZ3_IFACE:-antizapret-awg3}" "$DATA/clients/antizapret3" "${AZ3_IFACE:-antizapret-awg3}"
check_plan "$LAYER3" "${VPN3_IFACE:-vpn-awg3}" "$DATA/clients/vpn3" "${VPN3_IFACE:-vpn-awg3}"
if [ "$LAYER2" = 1 ]; then
    head_ "Слой AmneziaWG 2.0 (kernel-модуль)"
    check_kmod
    if [ -f "$DEST/az_kmod.py" ]; then
        if pending="$(python3 -IB "$DEST/az_kmod.py" --check 2>&1)"; then
            while IFS= read -r issue; do
                [ -z "$issue" ] || warn "AWG 2.0 · $issue" "До перезагрузки проверьте заголовки и dkms status по SSH."
            done <<< "$pending"
        else
            warn "Не удалось проверить AWG 2.0 для следующей загрузки" "Проверьте dkms status по SSH."
        fi
    fi
    check_iface "${AZ_IFACE:-antizapret-awg}" "${AZ_PORT:-0}" 2
    check_iface "${VPN_IFACE:-vpn-awg}" "${VPN_PORT:-0}" 2
    check_live "${AZ_IFACE:-antizapret-awg}" "$AWG_DIR/${AZ_IFACE:-antizapret-awg}.conf"
    check_live "${VPN_IFACE:-vpn-awg}" "$AWG_DIR/${VPN_IFACE:-vpn-awg}.conf"
    check_awg2_profile "${AZ_IFACE:-antizapret-awg}" "$AWG_DIR/${AZ_IFACE:-antizapret-awg}.conf"
    check_awg2_profile "${VPN_IFACE:-vpn-awg}" "$AWG_DIR/${VPN_IFACE:-vpn-awg}.conf"
    # check_iface_env здесь НЕ зовётся, и это не упущение. <iface>.env читает
    # userspace-датапас, а у слоя 2.0 его нет: он идёт на kernel-модуле под
    # awg-quick@, который берёт всё из .conf. Пишет этот файл только
    # build_iface3, поэтому у интерфейсов 2.0 его не бывает ни на одном
    # исправном сервере — и проверка, заданная им, жаловалась на всех подряд.
    check_ports "${AZ_IFACE:-antizapret-awg}" "${AZ_PORT:-}" "$DATA/clients/antizapret" AZ_PORT
    check_ports "${VPN_IFACE:-vpn-awg}" "${VPN_PORT:-}" "$DATA/clients/vpn" VPN_PORT
    check_client_hosts "${AWG_ENDPOINT2:-$AZ_HOST}" "$DATA/clients/antizapret" "${AZ_IFACE:-antizapret-awg}"
    check_client_hosts "${AWG_ENDPOINT2:-$AZ_HOST}" "$DATA/clients/vpn" "${VPN_IFACE:-vpn-awg}"
    check_peers "$AWG_DIR/${AZ_IFACE:-antizapret-awg}.conf" "$DATA/clients/antizapret" "${AZ_IFACE:-antizapret-awg}"
    check_peers "$AWG_DIR/${VPN_IFACE:-vpn-awg}.conf" "$DATA/clients/vpn" "${VPN_IFACE:-vpn-awg}"
    check_client_mtu "${MTU:-}" "$DATA/clients/antizapret" "${AZ_IFACE:-antizapret-awg}"
    check_client_mtu "${MTU:-}" "$DATA/clients/vpn" "${VPN_IFACE:-vpn-awg}"
fi

if [ "$LAYER3" = 1 ]; then
    version3=3.0
    if grep -Eq "^AWG_RandomTrailers=['\"]?on['\"]?$" "$AWG_DIR/obfuscation3.env" 2>/dev/null; then version3=3.1; fi
    head_ "Слой AmneziaWG $version3 (userspace)"
    if command -v amneziawg-go >/dev/null 2>&1; then ok "amneziawg-go установлен"
    else bad "нет amneziawg-go"; fi
    check_iface "${AZ3_IFACE:-antizapret-awg3}" "${AZ3_PORT:-0}" 3
    check_iface "${VPN3_IFACE:-vpn-awg3}" "${VPN3_PORT:-0}" 3
    check_live "${AZ3_IFACE:-antizapret-awg3}" "$AWG_DIR/${AZ3_IFACE:-antizapret-awg3}.conf"
    check_live "${VPN3_IFACE:-vpn-awg3}" "$AWG_DIR/${VPN3_IFACE:-vpn-awg3}.conf"
    check_iface_env "${AZ3_IFACE:-antizapret-awg3}" "${AZ3_SUBNET:-}" "${AZ3_PORT:-}" "" ""
    check_iface_env "${VPN3_IFACE:-vpn-awg3}" "${VPN3_SUBNET:-}" "${VPN3_PORT:-}" "" ""
    check_ports "${AZ3_IFACE:-antizapret-awg3}" "${AZ3_PORT:-}" "$DATA/clients/antizapret3" AZ3_PORT
    check_ports "${VPN3_IFACE:-vpn-awg3}" "${VPN3_PORT:-}" "$DATA/clients/vpn3" VPN3_PORT
    check_client_hosts "${AWG_ENDPOINT3:-$AZ_HOST}" "$DATA/clients/antizapret3" "${AZ3_IFACE:-antizapret-awg3}"
    check_client_hosts "${AWG_ENDPOINT3:-$AZ_HOST}" "$DATA/clients/vpn3" "${VPN3_IFACE:-vpn-awg3}"
    check_peers "$AWG_DIR/${AZ3_IFACE:-antizapret-awg3}.conf" "$DATA/clients/antizapret3" "${AZ3_IFACE:-antizapret-awg3}"
    check_peers "$AWG_DIR/${VPN3_IFACE:-vpn-awg3}.conf" "$DATA/clients/vpn3" "${VPN3_IFACE:-vpn-awg3}"
    check_client_mtu "${MTU3:-}" "$DATA/clients/antizapret3" "${AZ3_IFACE:-antizapret-awg3}"
    check_client_mtu "${MTU3:-}" "$DATA/clients/vpn3" "${VPN3_IFACE:-vpn-awg3}"
    # Параметры 3.0 живут только в памяти демона — спрашиваем через UAPI.
    # Но их отсутствие само по себе НЕ поломка: пресеты router и low объявлены
    # без header protection, паддинга и таймингов. Раньше доктор в обоих случаях
    # писал «параметры 3.0 не применены», и владелец исправного сервера шёл
    # искать несуществующую проблему. Поэтому сначала смотрим, что за пресет.
    v3_preset="$(sed -n 's/^META_PRESET=//p' "$AWG_DIR/obfuscation3.meta" 2>/dev/null | head -1)"
    # Источник истины — ПРОФИЛЬ, а не имя пресета: имя это ярлык, а клиентские
    # конфиги выписываются по профилю. Решаем так же, как генератор
    # (awg-obfuscation.sh: `[ -n "${AWG_HPK_HEX:-}" ]`), иначе доктор и
    # генератор разойдутся в понимании одного и того же файла.
    hpk_want=0
    # shellcheck disable=SC1090
    if [ -n "$( . "$AWG_DIR/obfuscation3.env" 2>/dev/null || true; printf '%s' "${AWG_HPK_HEX:-}" )" ]; then
        hpk_want=1
    fi
    v3_uapi="$DEST/awg3-uapi.py"
    # Спрашиваем ОБА интерфейса. Раньше проверялся только antizapret-awg3, и
    # полный туннель мог сколько угодно работать как 2.0 — доктор молчал.
    # Бит +x не проверяем: скрипт запускается через python3, и потеря права на
    # исполнение раньше давала диагноз «параметры не применены» на пустом месте.
    v3_missing=""
    for local_i in "${AZ3_IFACE:-antizapret-awg3}" "${VPN3_IFACE:-vpn-awg3}"; do
        if [ ! -f "$v3_uapi" ]; then
            warn "нечем спросить демона: нет $v3_uapi — состояние 3.0 неизвестно"
            v3_missing=""
            break
        fi
        # «Спросить не удалось» и «ключа нет» — разные диагнозы, и чинятся они
        # по-разному. Прежде обе ситуации сваливались в одну ветку.
        v3_live="$(python3 "$v3_uapi" show "$local_i" 2>/dev/null || true)"
        if [ -z "$v3_live" ]; then
            warn "$local_i: демон не ответил по UAPI — состояние 3.0 неизвестно"
            echo "     смотри: journalctl -u awg3@$local_i -n 30 --no-pager" >&2
            continue
        fi
        client_service=antizapret3
        [ "$local_i" != "${VPN3_IFACE:-vpn-awg3}" ] || client_service=vpn3
        for pair in RandomTrailers:random_trailers DisableCookies:disable_cookies; do
            key="AWG_${pair%:*}"; wire="${pair#*:}"
            want="$(unset "$key"; . "$AWG_DIR/obfuscation3.env"; printf '%s' "${!key:-}")"
            disk="$(sed -n "s/^$wire=//p" "$AWG_DIR/$local_i.v3" 2>/dev/null)"
            live="$(sed -n "s/^ *$wire *= *//p" <<< "$v3_live")"
            case "$want" in
                on) expected=1 ;;
                off) expected=0 ;;
                "") expected=""; [ "$live" = 0 ] && live="" ;;
                *) bad "Недопустимое значение $key"; continue ;;
            esac
            if [ "$disk" != "$expected" ]; then
                bad "$local_i ${pair%:*} в .v3 расходится с профилем" "awg-obfuscation --v3 --reapply"
            elif [ -n "$v3_live" ] && [ "$v3_live" != "?" ]; then
                if [ "$live" != "$expected" ]; then
                    bad "$local_i ${pair%:*} у демона расходится с профилем" "awg-obfuscation --v3 --reapply"
                elif [ -n "$want" ]; then
                    ok "$local_i ${pair%:*} = $want"
                fi
            fi
            # После ручной миграции сервер уже может быть исправен, пока
            # выданные конфиги всё ещё содержат прежний набор полей.
            stale=0
            for cfg in "$DATA/clients/$client_service"/*-am.conf; do
                [ -f "$cfg" ] || continue
                got="$(sed -n "s/^${pair%:*} *= *//p" "$cfg")"
                if [ "$got" != "$want" ]; then stale=$((stale + 1)); fi
            done
            if [ "$stale" != 0 ]; then
                bad "$local_i ${pair%:*} расходится с профилем у $stale клиентов awg3" \
                    "выполни awg-client regen-all awg3 и раздай обновлённые конфиги"
            fi
        done
        case "$v3_live" in
            *header_protection_key*)
                if [ "$hpk_want" = 1 ]; then
                    ok "$local_i: header protection применена (пресет ${v3_preset:-?})"
                else
                    # Применена, хотя профиль её не объявляет: так выглядит
                    # застрявший .v3 от прежнего, более сильного профиля.
                    # Сервер ждёт header protection, клиентские конфиги выданы
                    # без неё — не сходится НИКТО. Раньше здесь печаталось ok,
                    # то есть самый разрушительный исход был зелёным.
                    bad "$local_i: header protection есть, а профиль ${v3_preset:-?} её не объявляет" \
                        "клиенты выданы без неё и не подключатся — awg-obfuscation --v3 --reapply"
                fi ;;
            *) v3_missing="$v3_missing $local_i" ;;
        esac
    done
    if [ -n "$v3_missing" ]; then
        if [ "$hpk_want" = 1 ]; then
            warn "профиль ${v3_preset:-?} объявляет header protection, но её нет:${v3_missing}" \
                 "починить: awg-obfuscation --v3 --reapply"
            echo "     профиль: $AWG_DIR/obfuscation3.env (ищи AWG_HPK_HEX)" >&2
            echo "     параметры:$(for i in $v3_missing; do printf ' %s' "$AWG_DIR/$i.v3"; done)" >&2
        else
            ok "профиль ${v3_preset:-?} — без header protection, так и задумано (${v3_missing# })"
            echo "     опции 3.1 независимы. Для header protection" >&2
            echo "     в боте: 🛡 Обфускация → 🛠 Сменить пресет," >&2
            echo "     или руками: awg-obfuscation --v3 --preset medium --regenerate --apply" >&2
            echo "     и раздай клиентам свежие конфиги: awg-client regen-all" >&2
        fi
    fi
    # Та же сверка, но файла с файлом: работает и тогда, когда демона спросить
    # нечем, и ловит застрявший .v3 ДО перезапуска датапаса.
    for local_i in "${AZ3_IFACE:-antizapret-awg3}" "${VPN3_IFACE:-vpn-awg3}"; do
        check_v3_stale "$AWG_DIR/$local_i.v3" "$hpk_want" "${v3_preset:-?}"
    done
fi

# ── профиль обфускации ──────────────────────────────────────────────────────
head_ "Профиль обфускации"
inspect31() {
    local iface="$1" svc="$2" subnet="$3" port="$4" port_key="$5"
    local dir="$DATA/clients/$svc" profile="$AWG_DIR/obfuscation31.env"
    local f expected actual mismatch=0 key
    check_plan 1 "$iface" "$dir" "$iface"
    check_iface "$iface" "$port" 3
    check_iface_env "$iface" "$subnet" "$port" "" ""
    check_live "$iface" "$AWG_DIR/$iface.conf"
    check_ports "$iface" "$port" "$dir" "$port_key"
    check_client_hosts "${AWG_ENDPOINT31:-$AZ_HOST}" "$dir" "$iface"
    check_peers "$AWG_DIR/$iface.conf" "$dir" "$iface"
    check_client_mtu "${MTU31:-}" "$dir" "$iface"
    if [ ! -s "$profile" ] || [ ! -s "$AWG_DIR/$iface.v3" ]; then
        bad "$iface: нет профиля или файла .v3"; return
    fi
    if python3 "$DEST/awg3-uapi.py" verify "$iface" "$AWG_DIR/$iface.v3" >/dev/null 2>&1; then
        ok "$iface подтвердил параметры 3.1"
    else
        bad "$iface не подтвердил параметры 3.1" "awg-obfuscation --v31 --reapply"
    fi
    for key in RandomTrailers DisableCookies; do
        expected="$(sed -n "s/^AWG_$key=//p" "$profile" | tr -d "'\"")"
        local wire value
        if [ "$key" = RandomTrailers ]; then wire=random_trailers; else wire=disable_cookies; fi
        case "$expected" in on) value=1 ;; off) value=0 ;; "") value="" ;; *) value=invalid ;; esac
        actual="$(sed -n "s/^$wire=//p" "$AWG_DIR/$iface.v3")"
        if [ "$actual" != "$value" ] || { [ "$key" = RandomTrailers ] && [ "$expected" != on ]; }; then
            bad "$iface: $key расходится с профилем 3.1"
        fi
        for f in "$dir"/*-am.conf; do
            [ -f "$f" ] || continue
            actual="$(sed -n "s/^$key *= *//p" "$f")"
            if [ "$actual" != "$expected" ]; then mismatch=1; fi
        done
    done
    if [ "$mismatch" = 1 ]; then bad "$svc: устаревшие параметры 3.1" "awg-client regen-all awg31"; fi
}

if [ "${LAYER31:-0}" = 1 ]; then
    head_ "Отдельный слой AmneziaWG 3.1"
    inspect31 "$AZ31_IFACE" antizapret31 "$AZ31_SUBNET" "$AZ31_PORT" AZ31_PORT
    inspect31 "$VPN31_IFACE" vpn31 "$VPN31_SUBNET" "$VPN31_PORT" VPN31_PORT
fi

for pair in "obfuscation.env|2.0|$LAYER2" "obfuscation3.env|${version3:-3.x}|$LAYER3"; do
    f="${pair%%|*}"; rest="${pair#*|}"; ver="${rest%%|*}"; on="${rest##*|}"
    [ "$on" = 1 ] || continue
    if [ -s "$AWG_DIR/$f" ]; then ok "профиль $ver есть ($f)"; else bad "нет $AWG_DIR/$f"; fi
done
# незаменённый плейсхолдер — классический признак, что обфускация не применилась
if grep -rqs '__AWG3\?_OBFUSCATION__' "$AWG_DIR"/*.conf 2>/dev/null; then
    # Плейсхолдер у слоёв разный, и лечить надо тот слой, где он остался:
    # awg-obfuscation без --v3 перегенерирует профиль 2.0, а конфиг 3.0 как был
    # сломан, так и останется. Поэтому смотрим, в каком именно файле нашли.
    if grep -rqs '__AWG3_OBFUSCATION__' "$AWG_DIR"/*.conf 2>/dev/null; then
        bad "в конфиге слоя 3.0 остался плейсхолдер обфускации — awg-obfuscation --v3 --reapply && awg-client regen-all"
    fi
    if grep -rqs '__AWG_OBFUSCATION__' "$AWG_DIR"/*.conf 2>/dev/null; then
        bad "в конфиге слоя 2.0 остался плейсхолдер обфускации — awg-obfuscation --regenerate --apply && awg-client regen-all"
    fi
else
    ok "плейсхолдеров в конфигах нет"
fi

# ── DNS ─────────────────────────────────────────────────────────────────────
head_ "DNS"
if [ -f /etc/knot-resolver/kresd.conf ]; then
    miss=0
    for s in "${AZ_SUBNET:-}" "${VPN_SUBNET:-}" "${AZ3_SUBNET:-}" "${VPN3_SUBNET:-}" "${AZ31_SUBNET:-}" "${VPN31_SUBNET:-}"; do
        [ -n "$s" ] || continue
        # Форма СЕТЕВАЯ, как пишет ваниль и как теперь пишет awg-knot-view.sh:
        # '10.29.9.0/24'. Прежде искалась форма с адресом шлюза ('10.29.9.1/24'),
        # какой не бывает ни у ванили, ни у нас, — и замечание горело на каждом
        # исправном сервере, включая только что установленный.
        grep -q "view:addr('$s.0/24'" /etc/knot-resolver/kresd.conf && continue
        # Свой view нужен только там, где ваниль сама их держит: она описывает
        # view для split-подсетей, а для полного VPN их может не быть вовсе —
        # тогда и нам добавлять некуда, и это не проблема.
        if grep -q "view:addr('${s%.*}\." /etc/knot-resolver/kresd.conf; then
            miss=$((miss+1))
        fi
    done
    [ "$miss" = 0 ] && ok "view для подсетей слоя на месте" \
                    || warn "в kresd.conf не хватает view для $miss подсетей (awg-knot-view.sh)"
else
    warn "kresd.conf не найден — DNS-проверка пропущена"
fi

# ── глубокая проверка ───────────────────────────────────────────────────────
if [ "$DEEP" = 1 ]; then
    head_ "Проверка связности (локальный клиент на VPS)"
    deep_impl="$(dirname "$(readlink -f "$0")")/awg-doctor-deep.py"
    [ -f "$deep_impl" ] || deep_impl="$DEST/awg-doctor-deep.py"
    probe_tunnel() {
        local DOC_SVC="$1" DOC_IFACE="$2" DOC_GATEWAY="$3"
        if deep_result="$(python3 "$deep_impl" "$DOC_SVC" "$DOC_IFACE" "$DOC_GATEWAY" "$AWG_DIR" "$DEST" 2>/dev/null)" \
                && [ -n "$deep_result" ]; then
            while IFS='|' read -r status message; do
                case "$status" in
                    OK) ok "$message" ;;
                    NOTICE) warn "$message" ;;
                    WARN) if [ "$STRICT" = 1 ]; then bad "$message"; else warn "$message"; fi ;;
                    FAIL) bad "$message" ;;
                    *) bad "неверный ответ локального deep-теста" ;;
                esac
            done <<< "$deep_result"
        else
            bad "не удалось запустить локальный deep-тест" "проверь поставку awg-doctor-deep.py и Python"
        fi
    }
    if [ "$LAYER2" = 1 ]; then probe_tunnel antizapret "${AZ_IFACE:-antizapret}" "${AZ_SUBNET:-10.29.8}.1"; fi
    if [ "$LAYER3" = 1 ]; then probe_tunnel antizapret3 "${AZ3_IFACE:-antizapret-awg3}" "${AZ3_SUBNET:-10.29.10}.1"; fi
    if [ "$LAYER2" = 1 ]; then probe_tunnel vpn "${VPN_IFACE:-vpn}" "${VPN_SUBNET:-10.28.8}.1"; fi
    if [ "$LAYER3" = 1 ]; then probe_tunnel vpn3 "${VPN3_IFACE:-vpn-awg3}" "${VPN3_SUBNET:-10.28.10}.1"; fi
    if [ "${LAYER31:-0}" = 1 ]; then
        probe_tunnel vpn31 "$VPN31_IFACE" "$VPN31_SUBNET.1"
        probe_tunnel antizapret31 "$AZ31_IFACE" "$AZ31_SUBNET.1"
    fi
fi

if [ "${AWG_DOCTOR_AWG_ONLY:-0}" != 1 ]; then
    check_vless
fi
finish_report
