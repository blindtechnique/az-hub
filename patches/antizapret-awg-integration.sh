#!/usr/bin/env bash
# antizapret-awg-integration.sh — слой настоящего AmneziaWG 2.0 ПОВЕРХ уже
# установленного AntiZapret. ПАРАЛЛЕЛЬНЫЙ и НЕРАЗРУШАЮЩИЙ:
#
#   * ванильный AntiZapret не трогается НИ БАЙТОМ: wg-quick@ остаётся активным,
#     up.sh/client.sh не патчатся, редиректы 540/580 и 52xxx→51xxx работают штатно;
#   * AmneziaWG 2.0 живёт на своих интерфейсах antizapret-awg/vpn-awg, своих
#     подсетях (третий октет +1: 10.29.9/10.28.9) и своём UDP-порту;
#   * порт по умолчанию РАНДОМНЫЙ (не пересекается с зарезервированными и занятыми),
#     выбирается ОДИН РАЗ и дальше закреплён в services.env — повторные запуски
#     его не меняют (иначе умрут клиентские конфиги);
#   * NAT/DNS/защиты ванили покрывают наши подсети автоматически (правила up.sh
#     ходят по агрегатам $IP.29.0.0/16 и $IP.28.0.0/15), INPUT policy = ACCEPT,
#     поэтому наш порт открывать не нужно. Единственная точка касания ванили —
#     view:addr в kresd.conf для наших подсетей (awg-knot-view.sh, идемпотентно);
#   * совместимо с админ-панелями (AdminPanelAZ и т.п.) — они управляют ванилью
#     через client.sh и не видят наш слой.
#
# Флаги:
#   --preset X --template Y --fp Z --mtu N --host H   параметры обфускации
#   --az-port N / --vpn-port N   зафиксировать порты вручную (иначе рандом)
#   --awg31                     новый слой awg3 с RandomTrailers и DisableCookies
#   --random-trailers on|off|omit и --disable-cookies on|off|omit задаются отдельно
#                               по умолчанию оба поля отсутствуют для совместимости
#   --preset3 X --template3 Y    обфускация ОТДЕЛЬНО для слоя 3.0 (пусто = как 2.0)
#   --az3-port N / --vpn3-port N порты слоя 3.0 вручную (иначе рандом)
#   --update    обновить код/сервисы БЕЗ смены обфускации и портов
#   --reconfigure  выпустить НОВЫЙ профиль обфускации (клиентам нужен переимпорт)
#   --plan      показать, что сделает прогон, и выйти, ничего не изменив
#   --migrate   миграция старых режимов (replace/keep) на parallel
set -euo pipefail

PRESET="medium"; TEMPLATE=""; FP="chrome"; MTU=1320; HOST=""
COMPONENT_DEPS=""; PREPARE_GO31=0; UPDATE=0; MIGRATE=0; CLI_AZ_PORT=""; CLI_VPN_PORT=""
# Слой 3.0 настраивается отдельно. Пусто = «как у слоя 2.0»: именно так вели
# себя все установки до появления раздельных пресетов, и менять им профиль
# молча нельзя. Объявляем здесь, потому что скрипт работает под set -u.
RECONFIGURE=0
PLAN=0
PRESET3=""; TEMPLATE3=""; CLI_AZ3_PORT=""; CLI_VPN3_PORT=""
# какие версии протокола поднимать: 2 | 3 | both
AWG_VER="both"
# версии апстрима для слоя 3.0 (переопределяются переменными окружения)
#
# Сборка DKMS проверяется для обеих ревизий в tests/kernel-build.sh.
# 4569c4c (v3.1.20260906) → 63ed35d (v3.1.20261113-02).
# Go 3.1 с исправлением обработки S4 (7a9b2d2). Профиль выбирается отдельно.
AWG_GO_REF="${AWG_GO_REF:-v3.1.20261116}"
# Какую ревизию модуля проект ОБЪЯВЛЯЕТ. Сверяется с тем, что отдал PPA; при
# расхождении install_awg говорит об этом, а не продолжает молча.
AWG_KMOD_EXPECT="${AWG_KMOD_EXPECT:-63ed35d}"
# AWG_TOOLS_REF здесь больше нет: утилиты awg/awg-quick слой 2.0 берёт из PPA
# (install_awg), а слой 3.0 общается с датапасом через UAPI-сокет и от версии
# утилит не зависит. Переменная объявлялась, но не использовалась нигде —
# читатель считал, что версия зафиксирована, хотя это было не так.
SRC=/opt/src
# Объявляется ПОСЛЕ SRC, и это не стиль. Поставленная выше, строка раскрылась
# бы в «/.amneziawg-kmod.ref» — метка молча уехала бы в корень файловой
# системы, а доктор на боевом сервере не нашёл бы её и сказал «поколение
# неизвестно». Проверяется разделом 1 в tests/test_kmod_stamp.sh.
# shellcheck disable=SC2034  # читает подключаемый az_awg_kernel.sh
AWG_KMOD_STAMP="$SRC/.amneziawg-kmod.ref"
CLI_TRAILERS=""; CLI_COOKIES=""; REQUEST_MTU3=1380
while [ $# -gt 0 ]; do
    case "$1" in
        --awg) AWG_VER="$2"; shift 2 ;;
        --preset) PRESET="$2"; shift 2 ;;
        --template) TEMPLATE="$2"; shift 2 ;;
        --fp) FP="$2"; shift 2 ;;
        --mtu3) REQUEST_MTU3="$2"; shift 2 ;;
        --mtu) MTU="$2"; shift 2 ;;
        --host) HOST="$2"; shift 2 ;;
        --az-port) CLI_AZ_PORT="$2"; shift 2 ;;
        --vpn-port) CLI_VPN_PORT="$2"; shift 2 ;;
        --awg31) CLI_TRAILERS=on; CLI_COOKIES=on; shift ;;
        --random-trailers|--disable-cookies)
            case "${2:-}" in on|off|omit) ;; *) echo "$1 ожидает on, off или omit" >&2; exit 2 ;; esac
            if [ "$1" = --random-trailers ]; then CLI_TRAILERS="$2"; else CLI_COOKIES="$2"; fi
            shift 2 ;;
        --preset3) PRESET3="$2"; shift 2 ;;
        --template3) TEMPLATE3="$2"; shift 2 ;;
        --az3-port) CLI_AZ3_PORT="$2"; shift 2 ;;
        --vpn3-port) CLI_VPN3_PORT="$2"; shift 2 ;;
        --component-deps) COMPONENT_DEPS="$2"; shift 2 ;;
        --prepare-go31) PREPARE_GO31=1; shift ;;
        --update) UPDATE=1; shift ;;
        --plan) PLAN=1; shift ;;
        --reconfigure) RECONFIGURE=1; shift ;;
        --migrate) MIGRATE=1; shift ;;
        # legacy-флаг старого установщика: parallel теперь единственный режим
        --keep-wireguard) shift ;;
        *) echo "Неизвестный флаг: $1" >&2; exit 2 ;;
    esac
done
[[ "$MTU" =~ ^[0-9]+$ ]] || MTU=1320
[[ "$REQUEST_MTU3" =~ ^1[0-9]{3}$ ]] && (( REQUEST_MTU3 >= 1280 && REQUEST_MTU3 <= 1420 )) || exit 2

[ "$(id -u)" = 0 ] || { echo "Запускать под root"; exit 1; }
AWG_DIR="/etc/amnezia/amneziawg"
WG_DIR="/etc/wireguard"
OVERLAY="$(dirname "$(readlink -f "$0")")/../overlay"
SIGPATCH="$(dirname "$(readlink -f "$0")")/kmod-udp-tunnel-sig.py"
DEST="/opt/antizapret-awg"
DATA_DIR="$DEST"
if [[ -f "$DEST/.state-v1" ]]; then DATA_DIR="/var/lib/az-hub/state"; fi
SERVICES="$AWG_DIR/services.env"
# Метка незавершённой миграции: лежит рядом с планом сервисов, содержит режим,
# из которого мигрировали. Существует только между началом и концом do_migrate.
# shellcheck disable=SC2034  # читает подключаемый az_awg_migration.sh
MIGRATE_MARK="$AWG_DIR/.migrate-in-progress"
# Взводится, если конфиги клиентов пересоздать не удалось. Прогон при этом
# доводится до конца — сервер уже настроен, — но код возврата обязан быть
# ненулевым: «не подключится никто» с нулём автоматика читает как успех.
_regen_failed=0

log() { printf '\033[1;32m[integration]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[integration]\033[0m %s\n' "$*" >&2; }

# ── порты ────────────────────────────────────────────────────────────────────
# Зарезервировано ванильным AntiZapret (up.sh + setup.sh):
#   51443/51080  ListenPort ванильных wg-интерфейсов
#   52443/52080  редирект 52xxx→51xxx для junk-only «-am» клиентов ванили
#   540/580      резервные UDP-порты WireGuard (REDIRECT → 51xxx)
#   80/443/504/508  резервные порты OpenVPN (REDIRECT → 50xxx)
#   50080/50443  реальные порты OpenVPN
#   1194         классический OpenVPN, 53 — DNS, 22 — ssh
RESERVED_PORTS="22 53 80 443 504 508 540 580 1194 50080 50443 51080 51443 52080 52443"

# Поле берём с конца, а не по номеру: `ss -lunH` печатает колонку Netid не
# на всех версиях iproute2 (при фильтре по одному протоколу она опускается),
# и жёсткий $4/$5 угадывает лишь на одной из раскладок. Локальный адрес —
# предпоследнее поле в любой. `|| true` обязателен: когда UDP-слушателей нет
# вовсе, grep не находит ничего и отдаёт 1, а pipefail протаскивает это в
# подстановку, где вызов стоит первым.
#
# До этой правки здесь стояло $5 — колонка Peer, «0.0.0.0:*». Она не
# заканчивается цифрой, поэтому список занятых портов был ПУСТ ВСЕГДА, а сам
# вызов возвращал 1 и ронял присваивание exclude под set -e.
busy_ports() { ss -lunH 2>/dev/null | awk '{print $(NF-1)}' | grep -oE '[0-9]+$' | sort -u || true; }

pick_random_port() {  # pick_random_port [исключить...] — свободный порт 20000-59999
    local exclude p tries=0
    # RESERVED_PORTS разделены пробелами, busy_ports отдаёт по строке на порт.
    # Приводим к одному разделителю СРАЗУ: сравнение ниже ищет " $p " и на
    # переводах строк промахнулось бы, вернув занятый порт как свободный.
    exclude="$RESERVED_PORTS $(busy_ports) $*"
    exclude="${exclude//$'\n'/ }"
    while :; do
        p="$(shuf -i 20000-59999 -n 1)"
        # Без трубы намеренно: `printf | grep -q` под pipefail отдаёт 141,
        # когда совпадение нашлось в начале длинного списка (grep выходит по
        # первому совпадению, printf ловит SIGPIPE). 141 ≠ 0 — то есть ветка
        # || срабатывала, и ЗАНЯТЫЙ порт объявлялся свободным, а на первой
        # установке он закрепляется в services.env навсегда.
        case " $exclude " in
            *" $p "*) ;;                        # занят — берём следующий
            *) echo "$p"; return 0 ;;
        esac
        tries=$((tries + 1))
        [ "$tries" -gt 200 ] && { err "не нашёл свободный порт"; return 1; }
    done
}

valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

install_qr() {
    # Use the signed distribution packages for the system CLI, including AWG 3.1 alone.
    if /usr/bin/python3 -I -c 'import segno' 2>/dev/null; then return 0; fi
    if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-remove --no-upgrade python3-segno; then
        err "Для QR в консоли нужен пакет python3-segno. Выдача файлов доступна."
    fi
}

# ── 1b. amneziawg-go для слоя 3.0 ────────────────────────────────────────────
# Параметры 3.0 kernel-модуль уже знает — апстрим влил их в master 30.07.2026
# (PR #192). Но переезд отложен: на модуле открыты регрессии #215 и
# amnezia-client #3043, «хендшейк проходит, трафика нет». Поэтому 3.0 работает
# на userspace-демоне, который приходится собирать из исходников: пакетов нет.
# Слою 2.0 это никак не мешает — он остаётся на модуле.
install_awg3() {
    # Проверяем запущенный по PATH бинарник. Локальный checkout может быть новее.
    local cur=""
    if command -v amneziawg-go >/dev/null 2>&1; then
        cur="$(amneziawg-go --version 2>&1 | grep -oE 'v[0-9][0-9.]*' | head -1 || true)"
        if [ "$cur" = "$AWG_GO_REF" ] && command -v awg >/dev/null; then
            log "amneziawg-go $cur — актуален"
            return 0
        fi
    fi
    export DEBIAN_FRONTEND=noninteractive GOFLAGS=-buildvcs=false
    apt-get install -y -qq build-essential git make curl ca-certificates >/dev/null
    # Standalone builds use the caller's private staging directory. Never
    # replace a panel's Go installation, shell profile or source checkout.
    local private_go=""
    if [[ ${PREPARE_GO31:-0} == 1 && ${AWG_PRIVATE_BUILD:-0} == 1 ]]; then
        local stage_dir
        stage_dir="$(dirname -- "${AWG_STAGE_ENGINE:?}")"
        private_go="$(mktemp -d "$stage_dir/build.XXXXXXXX")"
        local SRC="$private_go"
        export HOME="$private_go" GOPATH="$private_go/gopath" GOCACHE="$private_go/cache"
        export GOMODCACHE="$private_go/gopath/pkg/mod" GOENV=off GOWORK=off
        unset GOROOT
    fi
    # A systemd system service can start without HOME or Go cache paths.
    export HOME="${HOME:-/root}"
    export GOPATH="${GOPATH:-$HOME/go}" GOCACHE="${GOCACHE:-$HOME/.cache/go-build}"
    export GOMODCACHE="${GOMODCACHE:-${GOPATH%%:*}/pkg/mod}"
    install_go3 "$private_go"
    export PATH="$PATH:/usr/local/go/bin"
    mkdir -p "$SRC"
    if [ ! -d "$SRC/amneziawg-go/.git" ]; then
        git clone -q https://github.com/amnezia-vpn/amneziawg-go.git "$SRC/amneziawg-go"
    fi
    cd "$SRC/amneziawg-go"; git fetch -q --all --tags; git checkout -q "$AWG_GO_REF"
    log "Сборка amneziawg-go $AWG_GO_REF…"
    make >/dev/null
    if [[ "$AWG_GO_REF" == v* ]] && ! "$SRC/amneziawg-go/amneziawg-go" --version |
        awk -v ref="$AWG_GO_REF" 'NR==1 {ok=($2==ref)} END {exit !ok}'; then
        err "Собранный движок не соответствует $AWG_GO_REF"
        return 1
    fi
    if [ "${PREPARE_GO31:-0}" = 1 ] && [ -n "${AWG_STAGE_ENGINE:-}" ]; then
        install -m0755 "$SRC/amneziawg-go/amneziawg-go" "$AWG_STAGE_ENGINE"
        "$AWG_STAGE_ENGINE" --version >/dev/null
        return
    fi
    local dest=/usr/local/bin/amneziawg-go stage
    stage="$(mktemp -d /usr/local/bin/.awg-go.XXXXXXXX)"
    install -m0755 "$SRC/amneziawg-go/amneziawg-go" "$stage/new"
    "$stage/new" --version >/dev/null
    if [ -f "$dest" ]; then
        cp -pL "$dest" "$stage/previous"
    fi
    mv -f "$stage/new" "$dest"
    AWG_GO_STAGE="$stage"
    log "amneziawg-go готов"
}

finish_engine() {
    local failed="$1" stage="${AWG_GO_STAGE:-}" i
    shift
    if [ -n "$stage" ]; then
        if [ "$failed" != 0 ] && [ -f "$stage/previous" ]; then
            err "Возвращаю предыдущий amneziawg-go для обоих интерфейсов"
            mv -f "$stage/previous" /usr/local/bin/amneziawg-go || return 1
            for i in "$@"; do
                systemctl restart "awg3@$i" || err "Не удалось вернуть awg3@$i, проверь journalctl"
            done
        fi
        rm -f "$stage/previous"
        rmdir "$stage"
        AWG_GO_STAGE=""
    fi
    return "$failed"
}

install_go3() {
    local want ver sha tgz
    if command -v go >/dev/null 2>&1; then
        # `|| true` на весь конвейер: command -v выше подтверждает наличие
        # файла, но не работоспособность. Битый GOROOT после оборванной
        # установки или чужая архитектура дают ненулевой код, и присваивание
        # убивало установщик ДО строки «Установка Go». Пустой ver ниже уже
        # трактуется как «не годится» и ведёт к переустановке.
        ver="$(go version 2>/dev/null | awk '{print $3}' || true)"
        # amneziawg-go 3.0 требует go >= 1.25 (его go.mod)
        [ "$(printf '%s\ngo1.25.0\n' "$ver" | sort -V | head -1)" = "go1.25.0" ] && return 0
    fi
    log "Установка Go с go.dev…"
    # `|| true` обязателен: без сети curl отдаёт ненулевой код, pipefail его
    # протаскивает, и присваивание убивало прогон ДО строки ниже — той самой,
    # что должна была сказать «не удалось узнать версию Go».
    want="$(curl -fsSL https://go.dev/VERSION?m=text | head -1 || true)"
    [ -n "$want" ] || { err "не удалось узнать версию Go"; exit 1; }
    tgz="${want}.linux-$(dpkg --print-architecture).tar.gz"
    sha="$(curl -fsSL 'https://go.dev/dl/?mode=json' | python3 -c "
import json,sys
want=sys.argv[1]; f=sys.argv[2]
for rel in json.load(sys.stdin):
    if rel.get('version')==want:
        for fl in rel.get('files',[]):
            if fl.get('filename')==f: print(fl.get('sha256','')); break
" "$want" "$tgz" || true)"
    [ -n "$sha" ] || { err "не нашёл sha256 для $tgz"; exit 1; }
    mkdir -p "$SRC"; cd "$SRC"
    curl -fsSLO "https://go.dev/dl/$tgz"
    echo "$sha  $tgz" | sha256sum -c - >/dev/null || { err "контрольная сумма Go не сошлась"; exit 1; }
    if [[ -n ${1:-} ]]; then
        tar -C "$1" -xzf "$tgz" || return 1
        export PATH="$1/go/bin:$PATH"
        "$1/go/bin/go" version >/dev/null || return 1
        return 0
    fi
    rm -rf /usr/local/go && tar -C /usr/local -xzf "$tgz" && rm -f "$tgz"
    ln -sf /usr/local/go/bin/go /usr/local/bin/go
    echo 'export PATH=$PATH:/usr/local/go/bin' > /etc/profile.d/go.sh
}

# ── 2. overlay ───────────────────────────────────────────────────────────────
# При ошибке на одном источнике cp продолжает копировать остальные файлы.
# Проверяем модули до замены прежних точек входа и до установки пакетов.
OVERLAY_MODULES=(
    "$OVERLAY/bin/az_move_protocol.py" "$OVERLAY/bin/az_move_transport.py" "$OVERLAY/bin/az_move_traffic.py"
    "$OVERLAY/bin/az_move_native_traffic.py" "$OVERLAY/bin/az_move_telegram.py" "$OVERLAY/bin/az_move_wg.py"
    "$OVERLAY/bin/az_move_ovpn.py" "$OVERLAY/bin/az_move_vless.py" "$OVERLAY/bin/az_move.py"
    "$OVERLAY/bin/az_move_session.py" "$OVERLAY/bin/az_move_console.py"
    "$OVERLAY/bin/az_nodes.py" "$OVERLAY/bin/az_reserve.py" "$OVERLAY/bin/az_nodes_menu.py" "$OVERLAY/bin/az_nodes_console.py"
    "$OVERLAY/bin/az_nodes_monitor.py" "$OVERLAY/bin/az_nodes_portal.py" "$OVERLAY/bin/az_nodes_gateway.py"
    "$OVERLAY/bin/az_nodes_join.py" "$OVERLAY/bin/az_nodes_admin.py" "$OVERLAY/bin/az_nodes_workflow.py"
    "$OVERLAY/bin/az_nodes_groups.py" "$OVERLAY/bin/az_nodes_group_menu.py"
    "$OVERLAY/bin/az_nodes_keys.py" "$OVERLAY/bin/az_relay_stream.py" "$OVERLAY/bin/az_relay.py" "$OVERLAY/bin/az_relay_menu.py"
    "$OVERLAY/bin/az_ingress.py" "$OVERLAY/bin/az_scan_watch.py"
    "$OVERLAY/bin/az_recovery.py" "$OVERLAY/bin/az_recovery_address.py" "$OVERLAY/bin/az_recovery_control.py" "$OVERLAY/bin/az_recovery_console.py"
    "$OVERLAY/bin/az_recovery_network.py" "$OVERLAY/bin/az_recovery_doctor.py"
    "$OVERLAY/bin/az_bot_reader.py" "$OVERLAY/bin/az_bot_presence.py" "$OVERLAY/bin/az_bot_clients.py"
    "$OVERLAY/bin/az_bot_files.py" "$OVERLAY/bin/az_bot_hwid.py" "$OVERLAY/bin/az_bot_requests.py"
    "$OVERLAY/bin/az_mtproxyl.py" "$OVERLAY/bin/az_mt_telemt.py" "$OVERLAY/bin/az_mt_store.py"
    "$OVERLAY/bin/az_mt_delivery.py" "$OVERLAY/bin/az_mt_users.py" "$OVERLAY/bin/az_mt_policy.py"
    "$OVERLAY/bin/az_mt_docker.py" "$OVERLAY/bin/az_mt_selfmask.py" "$OVERLAY/bin/az_mt_status.py"
    "$OVERLAY/bin/az_release.py" "$OVERLAY/bin/az_calls_assets.py" "$OVERLAY/bin/az_calls_delivery.py"
    "$OVERLAY/bin/az_calls_kernels.py" "$OVERLAY/bin/az_calls_linux.py" "$OVERLAY/bin/az_calls.py"
    "$OVERLAY/bin/az_diagnosis_route.py" "$OVERLAY/bin/az_diagnosis.py" "$OVERLAY/bin/az_diagnosis_ip.py"
    "$OVERLAY/bin/az_boot.py" "$OVERLAY/bin/az_diagnosis_reboot.py"
    "$OVERLAY/bin/az_metrics.py" "$OVERLAY/bin/az_diagnosis_net.py" "$OVERLAY/bin/az_diagnosis_compare.py" "$OVERLAY/bin/az_diagnosis_operations.py"
    "$OVERLAY/bin/az_diagnosis_repair.py" "$OVERLAY/bin/az_console_doctor.py"
    "$OVERLAY/bin/az_access_units.py" "$OVERLAY/bin/az_access_network.py" "$OVERLAY/bin/az_entrypoints.py" "$OVERLAY/bin/az_share_files.py" "$OVERLAY/bin/az_share_policy.py"
    "$OVERLAY/bin/az_registry_store.py" "$OVERLAY/bin/az_registry_inventory.py" "$OVERLAY/bin/az_connections.py" "$OVERLAY/bin/az_guide.py" "$OVERLAY/bin/az_registry_cards.py"
    "$OVERLAY/bin/az_registry_devices.py" "$OVERLAY/bin/az_registry_delete.py" "$OVERLAY/bin/az_registry_traffic.py" "$OVERLAY/bin/az_registry_page.py"
    "$OVERLAY/bin/az_templates.py" "$OVERLAY/bin/az_template_issue.py" "$OVERLAY/bin/az_template_menu.py"
    "$OVERLAY/bin/awg_stats_wg.py" "$OVERLAY/bin/awg_stats_ovpn.py" "$OVERLAY/bin/az_openvpn_status.py" "$OVERLAY/bin/awg_stats_vless.py" "$OVERLAY/bin/awg_stats_views.py"
    "$OVERLAY/bin/awg-doctor-endpoints.sh" "$OVERLAY/bin/awg-doctor-profiles.sh" "$OVERLAY/bin/awg-doctor-kernel.sh"
)

deploy_overlay() {
    python3 -B "$OVERLAY/bin/host_guard.py" dropins || return 1
    log "Развёртывание overlay в $DEST"
    python3 "$OVERLAY/bin/client_testa.py" --ensure-crypto || return 1
    mkdir -p "$DEST"
    python3 "$OVERLAY/bin/awg_state.py" protect "$DEST" || return 1
    # Права на УЖЕ выданные конфиги. До этой версии клиентские профили
    # создавались без umask — 0644 в каталоге 0755, — и приватные ключи всех
    # клиентов читал любой локальный пользователь. Новые файлы закрыты в
    # add_client, но на работающем сервере лежат старые, и сами они не
    # починятся. Поэтому чиним при каждом прогоне, а не только при установке.
    if [ -d "$DATA_DIR/clients" ]; then
        chmod 700 "$DATA_DIR/clients" 2>/dev/null \
            || err "не удалось закрыть $DATA_DIR/clients — приватные ключи клиентов остаются читаемыми"
        find "$DATA_DIR/clients" -mindepth 1 -type d -exec chmod 700 {} + 2>/dev/null || true
        find "$DATA_DIR/clients" -type f -exec chmod 600 {} + 2>/dev/null \
            || err "не удалось закрыть файлы в $DATA_DIR/clients — приватные ключи клиентов остаются читаемыми"
    fi
    cp "$OVERLAY/obfuscation/awg_obfuscate.py" "$OVERLAY/bin/awg-obfuscation.sh" "$OVERLAY/bin/az_prompt.py" \
       "$OVERLAY/bin/awg-export.py" "$OVERLAY/bin/client-awg.sh" "$OVERLAY/bin/client_testa.py" \
       "$OVERLAY/bin/awg-backup.sh" "$OVERLAY/bin/awg-reintegrate.sh" \
       "$OVERLAY/bin/awg-knot-view.sh" "$OVERLAY/bin/az_setup_runner.py" "$OVERLAY/bin/az_base_update.py" \
       "$OVERLAY/bin/az_list_guard.py" "$OVERLAY/bin/az_dns_guard.py" "$OVERLAY/bin/az_warp.py" \
       "${OVERLAY_MODULES[@]}" \
       "$OVERLAY/bin/client_endpoints.py" "$OVERLAY/bin/bot_upgrade.py" "$OVERLAY/bin/az_bot_runtime.py" "$OVERLAY/bin/az_bot_envs.py" "$OVERLAY/bin/awg_rollback.py" "$OVERLAY/bin/awg_archive.py" "$OVERLAY/bin/awg_state.py" "$OVERLAY/bin/awg_stats.py" "$OVERLAY/bin/az_geo.py" "$OVERLAY/bin/az_audit.py" "$OVERLAY/bin/az_approval.py" "$OVERLAY/bin/az_schedule.py" "$OVERLAY/bin/az_awg_import.py" "$OVERLAY/bin/az_reports.py" "$OVERLAY/bin/az_ovpn_events.py" "$OVERLAY/bin/az_console.py" "$OVERLAY/bin/az_console_info.py" "$OVERLAY/bin/az_console_common.py" "$OVERLAY/bin/az_console_card.py" "$OVERLAY/bin/az_console_connections.py" "$OVERLAY/bin/az_console_delivery.py" "$OVERLAY/bin/az_console_files.py" "$OVERLAY/bin/az_console_components.py" "$OVERLAY/bin/az_console_protocols.py" "$OVERLAY/bin/az_job_limits.py" "$OVERLAY/bin/az_access.py" "$OVERLAY/bin/az_quota.py" "$OVERLAY/bin/az_speed.py" "$OVERLAY/bin/az_queues.py" "$OVERLAY/bin/az_ovpn_speed.py" "$OVERLAY/bin/az_vless_speed.py" "$OVERLAY/bin/az_paths.py" "$OVERLAY/bin/az_state_readers.py" "$OVERLAY/bin/az_identity.py" "$OVERLAY/bin/az_clients.py" "$OVERLAY/bin/az_share.py" "$OVERLAY/bin/az_incy.py" "$OVERLAY/bin/az_router.py" \
       "$OVERLAY/bin/awg3-datapath.sh" "$OVERLAY/bin/awg3-uapi.py" \
       "$OVERLAY/obfuscation/awg3_obfuscate.py" \
       "$OVERLAY/bin/awg-doctor.sh" "$OVERLAY/bin/az_kmod.py" "$OVERLAY/bin/awg-selftest.py" \
       "$OVERLAY/bin/awg2-verify-profile.py" "$OVERLAY/bin/awg-doctor-deep.py" "$OVERLAY/bin/awg-doctor-vless.py" \
       "$OVERLAY/bin/awg-upstream-check.sh" "$DEST/" || {
        err "Не удалось скопировать исполняемые файлы слоя — установка/обновление остановлены"
        return 1
    }
    chmod +x "$DEST"/*.sh "$DEST"/*.py 2>/dev/null || true
    # Existing speed settings predate the early boot unit. Never start it mid-session.
    if [ -f /etc/systemd/system/az-hub-access.timer ] && systemctl is-enabled --quiet az-hub-access.timer; then
        python3 -IB - "$DEST" <<'PYBOOT' || return 1
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import az_access
az_access.ensure_timer(Path("/"))
PYBOOT
    fi
    ln -sf "$DEST/awg-obfuscation.sh" /usr/local/bin/awg-obfuscation
    ln -sf "$DEST/client-awg.sh" /usr/local/bin/awg-client
    ln -sf "$DEST/awg-backup.sh" /usr/local/bin/awg-backup
    install -m 644 "$OVERLAY/../bot/hub_update.py" "$DEST/hub_update.py" || return 1
    install -m 755 "$OVERLAY/../update.sh" /usr/local/bin/az-awg2-update || return 1
    ln -sf "$DEST/awg-doctor.sh" /usr/local/bin/awg-doctor
    if [ ! -e /usr/local/bin/az-hub ] && [ ! -L /usr/local/bin/az-hub ]; then
        ln -sT "$DEST/az_schedule.py" /usr/local/bin/az-hub || return 1
    fi
    # New installs scope resource limits to our own AWG 2 interfaces.
    # Older installs retain their original drop-ins during updates.
    if [ ! -e "$SERVICES" ] && [ "${LAYER2:-0}" = 1 ]; then
        local unit
        for unit in antizapret-awg vpn-awg; do
            install -D -m 644 "$OVERLAY/systemd/awg-quick@.service.d/override.conf" \
                "/etc/systemd/system/awg-quick@$unit.service.d/override.conf" || return 1
        done
    fi
    # самовосстановление после обновления AntiZapret. Три якоря:
    #  1) drop-in ExecStartPost на antizapret.service — самый надёжный: срабатывает
    #     при КАЖДОМ старте antizapret (загрузка/авто-апдейт/setup), переживает rm -rf;
    #  2) awg-reintegrate.service — на загрузке;
    #  3) хук в custom-up.sh — на старте antizapret (пока его не стёр setup.sh).
    mkdir -p /etc/systemd/system/antizapret.service.d
    cp "$OVERLAY/systemd/antizapret.service.d/awg-reintegrate.conf" \
        /etc/systemd/system/antizapret.service.d/awg-reintegrate.conf || return 1
    cp "$OVERLAY/../bot/awg-reintegrate.service" /etc/systemd/system/ 2>/dev/null || true
    local cu=/root/antizapret/custom-up.sh
    if [ -f "$cu" ] && ! grep -q 'awg-reintegrate' "$cu"; then
        printf '\n# AntiZapret-AWG: самовосстановление слоя AmneziaWG после обновления\n%s/awg-reintegrate.sh >/dev/null 2>&1 &\n' "$DEST" >> "$cu"
        log "hook самовосстановления добавлен в custom-up.sh"
    fi
    systemctl daemon-reload
    if [ "$UPDATE" != 1 ] || [ "${AWG_DEFER_REVISION:-0}" != 1 ]; then
        # Only the local checkout or the packaged revision identifies the installed code.
        local branch rev
        branch="${AWG_REPO_BRANCH:-}"
        if [ -z "$branch" ] && [ -e "$OVERLAY/../.git" ]; then
            branch="$(python3 -IB "$OVERLAY/bin/component_bundle.py" --checkout-channel)"
        fi
        if [ -z "$branch" ]; then
            branch="$(python3 -IB "$OVERLAY/bin/component_bundle.py" --archive-channel)"
        fi
        echo "${branch:-alpha}" > "$DEST/.layer-branch"
        rev="$(python3 -IB "$OVERLAY/bin/component_bundle.py" --revision)"
        printf '%s\n' "$rev" > "$DEST/.layer-rev"
    fi
    systemctl enable awg-reintegrate.service 2>/dev/null || true
}

# ── 3. план сервисов: интерфейсы, подсети, ПОРТЫ (рандом с закреплением) ──────
plan_services() {
    # наследуем клиентские подсети от ванильного AntiZapret (он мог быть поставлен
    # с альтернативным диапазоном 172.x вместо 10.x). Наши подсети — третий октет +1;
    # правила ванили ходят по агрегатам /16 и /15, так что NAT/DNS/защиты покрывают
    # нас автоматически.
    _subnet_of() {  # "10.29.8.1/24" → "10.29.8"; при отсутствии — fallback
        local addr; addr="$(awk -F'[ =/]+' '/^Address/{print $2; exit}' "$1" 2>/dev/null)"
        [ -n "$addr" ] && echo "${addr%.*}" || echo "$2"
    }
    local az_base vpn_base
    az_base="$(_subnet_of "$WG_DIR/antizapret.conf" "10.29.8")"
    vpn_base="$(_subnet_of "$WG_DIR/vpn.conf" "10.28.8")"
    # DNS = внутренний knot AntiZapret на шлюзе ВАНИЛЬНОЙ antizapret-подсети
    SERVER_DNS="${az_base}.1"

    AZ_IFACE=antizapret-awg;  VPN_IFACE=vpn-awg
    # Подсети закрепляем так же, как порты: от них зависят Address и AllowedIPs
    # всех выданных конфигов. Пересчёт из конфига ванили на каждом прогоне
    # означал бы, что её переезд на другой диапазон уводит сервер, а у клиентов
    # остаётся прежний адрес — regen-all это не чинит, он адреса не трогает.
    # Страж целостности плана. installed() здесь — это просто наличие файла,
    # поэтому сюда попадает и чужой файл по тому же пути, и свой, обрезанный
    # убитым прогоном. Без проверки дальше молча подставляются умолчания: порт,
    # подсеть, имя интерфейса — и выданные конфиги перестают подходить.
    # Спрашиваем только у включённого слоя: значения выключенного могут быть
    # пустыми законно.
    if [ -f "$SERVICES" ]; then
        local _k _miss=""
        # shellcheck disable=SC1090
        local _l2 _l3
        _l2="$(. "$SERVICES" 2>/dev/null; echo "${LAYER2:-1}")"
        _l3="$(. "$SERVICES" 2>/dev/null; echo "${LAYER3:-0}")"
        for _k in AZ_IFACE AZ_PORT AZ_SUBNET VPN_IFACE VPN_PORT VPN_SUBNET; do
            [ "$_l2" = 1 ] || continue
            # shellcheck disable=SC1090
            [ -n "$(. "$SERVICES" 2>/dev/null; eval "printf '%s' \"\${$_k:-}\"")" ] \
                || _miss="$_miss $_k"
        done
        for _k in AZ3_IFACE AZ3_PORT AZ3_SUBNET VPN3_IFACE VPN3_PORT VPN3_SUBNET; do
            [ "$_l3" = 1 ] || continue
            # shellcheck disable=SC1090
            [ -n "$(. "$SERVICES" 2>/dev/null; eval "printf '%s' \"\${$_k:-}\"")" ] \
                || _miss="$_miss $_k"
        done
        if [ -n "$_miss" ]; then
            err "$SERVICES неполон: нет значений для$_miss"
            err "Похоже, файл оставил другой установщик или прошлый прогон убили"
            err "посреди записи. Значения нужны целиком: от порта и подсети"
            err "зависят все выданные конфиги, и подставить их наугад нельзя."
            err "Восстанови файл из бэкапа:  awg-backup restore <архив>"
            exit 1
        fi
    fi

    local pin_az="" pin_vpn="" pin_az3="" pin_vpn3=""
    if [ -f "$SERVICES" ]; then
        # shellcheck disable=SC1090
        pin_az="$(. "$SERVICES" 2>/dev/null; echo "${AZ_SUBNET:-}")"
        # shellcheck disable=SC1090
        pin_vpn="$(. "$SERVICES" 2>/dev/null; echo "${VPN_SUBNET:-}")"
        # Слой 3.0 закрепляется ТАК ЖЕ. Раньше он пересчитывался на каждом
        # прогоне, то есть обоснование выше было написано и не применено к нему
        # двумя строками ниже. Достижимо не только настоящим переездом ванили:
        # _subnet_of при нечитаемом её конфиге отдаёт запасное значение, и один
        # такой прогон навсегда сдвигал подсети 3.0, пока у клиентов оставался
        # прежний Address.
        # shellcheck disable=SC1090
        pin_az3="$(. "$SERVICES" 2>/dev/null; echo "${AZ3_SUBNET:-}")"
        # shellcheck disable=SC1090
        pin_vpn3="$(. "$SERVICES" 2>/dev/null; echo "${VPN3_SUBNET:-}")"
    fi
    AZ_SUBNET="${pin_az:-${az_base%.*}.$(( ${az_base##*.} + 1 ))}"
    VPN_SUBNET="${pin_vpn:-${vpn_base%.*}.$(( ${vpn_base##*.} + 1 ))}"
    MODE=parallel

    # Слой 3.0 — ещё +1 к третьему октету, чтобы не пересечься со слоем 2.0.
    # Правила ванильного AntiZapret ходят по агрегатам /15 и /16, поэтому
    # NAT/DNS/защиты покрывают и эти подсети автоматически.
    AZ3_IFACE=antizapret-awg3
    AZ3_SUBNET="${pin_az3:-${az_base%.*}.$(( ${az_base##*.} + 2 ))}"
    VPN3_IFACE=vpn-awg3
    VPN3_SUBNET="${pin_vpn3:-${vpn_base%.*}.$(( ${vpn_base##*.} + 2 ))}"
    # Preserve the interface MTU on updates, reconfiguration and interrupted installs.
    MTU3="${REQUEST_MTU3:-1380}"
    if [ -f "$SERVICES" ]; then
        local saved_mtu3
        saved_mtu3="$(sed -n 's/^MTU3=//p' "$SERVICES")"
        if [ -n "$saved_mtu3" ]; then
            [[ "$saved_mtu3" =~ ^[1-9][0-9]{2,3}$ ]] || { err "Проверьте MTU3 в services.env"; return 1; }
            MTU3="$saved_mtu3"
        fi
    fi

    # порты: закреплённые (services.env) > CLI > рандом. Один раз выбранный порт
    # больше НИКОГДА не меняется молча — от него зависят все клиентские конфиги.
    local pinned_az="" pinned_vpn=""
    if [ -f "$SERVICES" ]; then
        # shellcheck disable=SC1090
        pinned_az="$(. "$SERVICES" 2>/dev/null; echo "${AZ_PORT:-}")"
        pinned_vpn="$(. "$SERVICES" 2>/dev/null; echo "${VPN_PORT:-}")"
        # порты старых режимов не наследуем: 51xxx/52xxx заняты ванилью
        # Молчать здесь нельзя: если владелец в своё время сам согласился на
        # зарезервированный порт (ask_port спрашивает и принимает «да»), то
        # каждый обычный прогон разыгрывал ему новый — а Endpoint у выданных
        # конфигов оставался старым. Новое значение тут же закрепляется в
        # services.env, поэтому сказать надо ровно один раз, но сказать.
        case "$pinned_az"  in 51443|52443)
            err "порт $pinned_az занят ванилью — беру новый"
            err "   конфиги antizapret придётся раздать заново: Endpoint в них старый"
            pinned_az="" ;;
        esac
        case "$pinned_vpn" in 51080|52080)
            err "порт $pinned_vpn занят ванилью — беру новый"
            err "   конфиги vpn придётся раздать заново: Endpoint в них старый"
            pinned_vpn="" ;;
        esac
    fi
    if [ -n "$CLI_AZ_PORT" ]; then
        valid_port "$CLI_AZ_PORT" || { err "--az-port: некорректный порт"; exit 2; }
        AZ_PORT="$CLI_AZ_PORT"
    else
        AZ_PORT="${pinned_az:-$(pick_random_port "$CLI_VPN_PORT" "$CLI_AZ3_PORT" "$CLI_VPN3_PORT")}"
    fi
    if [ -n "$CLI_VPN_PORT" ]; then
        valid_port "$CLI_VPN_PORT" || { err "--vpn-port: некорректный порт"; exit 2; }
        VPN_PORT="$CLI_VPN_PORT"
    else
        VPN_PORT="${pinned_vpn:-$(pick_random_port "$AZ_PORT" "$CLI_AZ3_PORT" "$CLI_VPN3_PORT")}"
    fi
    [ "$AZ_PORT" != "$VPN_PORT" ] || { err "Порты antizapret и vpn совпадают ($AZ_PORT)"; exit 2; }

    # порты слоя 3.0 — тоже закрепляются один раз
    local pinned_az3="" pinned_vpn3=""
    if [ -f "$SERVICES" ]; then
        pinned_az3="$(. "$SERVICES" 2>/dev/null; echo "${AZ3_PORT:-}")"
        pinned_vpn3="$(. "$SERVICES" 2>/dev/null; echo "${VPN3_PORT:-}")"
    fi
    # Порядок важен: явно заданный порт сильнее закреплённого, закреплённый —
    # сильнее случайного. Раньше порты 3.0 всегда были случайными, задать их
    # было нечем.
    AZ3_PORT="${CLI_AZ3_PORT:-${pinned_az3:-$(pick_random_port "$AZ_PORT" "$VPN_PORT" "$CLI_VPN3_PORT")}}"
    VPN3_PORT="${CLI_VPN3_PORT:-${pinned_vpn3:-$(pick_random_port "$AZ_PORT" "$VPN_PORT" "$AZ3_PORT")}}"
    if [ -f "$SERVICES" ]; then
        if [ "$AWG_VER" = 2 ] && grep -q '^LAYER31=1$' "$SERVICES"; then
            err "Для установленного awg31 нужен userspace. Сохраните слой 3.x."; return 1
        fi
        local p31
        for p31 in $(. "$SERVICES"; echo "${AZ31_PORT:-} ${VPN31_PORT:-}"); do
            case " $AZ_PORT $VPN_PORT $AZ3_PORT $VPN3_PORT " in
                *" $p31 "*) err "Порт $p31 занят отдельным слоем 3.1"; return 1 ;;
            esac
        done
    fi

    # какие слои считаем установленными
    case "$AWG_VER" in
        2)    LAYER2=1; LAYER3=0 ;;
        3)    LAYER2=0; LAYER3=1 ;;
        *)    LAYER2=1; LAYER3=1 ;;
    esac
    # Запись вынесена к вызывающему: без этого --plan писал бы services.env,
    # то есть «показать, ничего не делая» было бы неправдой.
    if [ "$LAYER2" = 1 ]; then
        log "Режим: parallel · подсети antizapret=$AZ_SUBNET.0/24 vpn=$VPN_SUBNET.0/24"
        log "Порты AmneziaWG: antizapret=$AZ_PORT vpn=$VPN_PORT (закреплены) · DNS AntiZapret=$SERVER_DNS"
    fi
    if [ "$LAYER3" = 1 ]; then
        log "AmneziaWG 3.x · antizapret3=$AZ3_PORT ($AZ3_SUBNET.0/24) · vpn3=$VPN3_PORT ($VPN3_SUBNET.0/24)"
    fi
}

write_services() {
    # Дойти сюда в режиме --plan можно только по ошибке в коде. Записать молча
    # значило бы соврать: пользователь просил показать, а не сделать.
    if [ "$PLAN" = 1 ]; then
        err "внутренняя ошибка: запись services.env в режиме --plan"
        exit 1
    fi
    local checked=""
    if [ "$MODE" = parallel ]; then
        checked="$(python3 -B "$OVERLAY/bin/host_guard.py" awg-base)" || return 1
        if [ -n "${base_settings:-}" ] && [ "$base_settings" != "$checked" ]; then
            err "Сеть AntiZapret изменилась во время установки. Проверьте подсети."
            return 1
        fi
    fi
    mkdir -p "$AWG_DIR"; umask 077
    local preserved=""
    if [ -f "$SERVICES" ]; then
        preserved="$(grep -E '^(AWG_ENDPOINT(2|3|31)|AWG_MIMIC(3|31)_(HOST|I[1-5])|LAYER31|MTU31|(AZ31|VPN31)_(IFACE|PORT|SUBNET|DNS|SPLIT))=' "$SERVICES" || true)"
    fi
    cat > "$SERVICES.new" <<EOF
# режим интеграции AmneziaWG (читается client-awg.sh и awg-reintegrate.sh)
MODE=$MODE
AZ_IFACE=$AZ_IFACE
AZ_PORT=$AZ_PORT
AZ_SUBNET=$AZ_SUBNET
AZ_DNS=$SERVER_DNS
AZ_SPLIT=1
VPN_IFACE=$VPN_IFACE
VPN_PORT=$VPN_PORT
VPN_SUBNET=$VPN_SUBNET
VPN_DNS=$SERVER_DNS
VPN_SPLIT=0
MTU=$MTU
# ── слой AmneziaWG 3.0 (userspace amneziawg-go) ──
LAYER2=$LAYER2
LAYER3=$LAYER3
AZ3_IFACE=$AZ3_IFACE
AZ3_PORT=$AZ3_PORT
AZ3_SUBNET=$AZ3_SUBNET
AZ3_DNS=$SERVER_DNS
AZ3_SPLIT=1
VPN3_IFACE=$VPN3_IFACE
VPN3_PORT=$VPN3_PORT
VPN3_SUBNET=$VPN3_SUBNET
VPN3_DNS=$SERVER_DNS
VPN3_SPLIT=0
MTU3=$MTU3
EOF
    if [ -n "$checked" ]; then printf '%s\n' "$checked" >> "$SERVICES.new"; fi
    if [ -n "$preserved" ]; then printf '%s\n' "$preserved" >> "$SERVICES.new"; fi
    if [[ ${AZ_EXPECT_FRESH:-0} == 1 && -n ${AZ_FIRST_DRAFT:-} && ! -f $SERVICES ]]; then
        python3 -B "$OVERLAY/bin/az_first_install.py" save "$AZ_FIRST_DRAFT" "$SERVICES.new" \
            "$CLI_COOKIES" "${AZ_FOLLOW:-}" <<<"$before" || return 1
    fi
    python3 "$OVERLAY/bin/awg-export.py" --sync-dns "$SERVICES" "$DATA_DIR/clients" \
        /root/antizapret "$WG_DIR" "$SERVICES.new" || return 1
    rm -f "$SERVICES.new"
}

gen_obfuscation3() {
    # Пусто — берём настройки слоя 2.0: так вели себя все установки до
    # появления раздельных пресетов, и молча менять им профиль нельзя.
    local p3="${PRESET3:-$PRESET}" t3="${TEMPLATE3:-$TEMPLATE}"
    # Пояснения — строго ДО строки с переносом: комментарий между `\` и
    # командой рвёт перенос, и префикс окружения становится обычным
    # присваиванием в текущей оболочке, до дочернего процесса не доходя.
    local -a options3=()
    [ -z "${CLI_TRAILERS:-}" ] || options3+=(--random-trailers "$CLI_TRAILERS")
    [ -z "${CLI_COOKIES:-}" ] || options3+=(--disable-cookies "$CLI_COOKIES")
    local mode3; mode3="$(obf_mode "$AWG_DIR/obfuscation3.env")"
    if [ "$mode3" = --reapply ]; then
        log "Профиль обфускации 3.x: применяется существующий (клиенты не трогаются)"
    else
        log "Профиль обфускации 3.x: preset=$p3 template=${t3:-default}"
    fi
    AWG3_AZ_CONF="$AWG_DIR/${AZ3_IFACE}.conf" AWG3_VPN_CONF="$AWG_DIR/${VPN3_IFACE}.conf" \
        "$DEST/awg-obfuscation.sh" --v3 --preset "$p3" ${t3:+--template "$t3"} \
        --fp "$FP" --mtu "$MTU3" ${HOST:+--host "$HOST"} "$mode3" "${options3[@]}"
}

# Keep the legacy cache consistent with the endpoint actually used by exports.
resolve_host() {
    local host
    host="$("$DEST/client-awg.sh" endpoint-default)" || return 1
    [[ "$host" =~ ^[A-Za-z0-9._:-]+$ ]] || { err "Некорректный Endpoint"; return 1; }
    printf '%s\n' "$host" > "$AWG_DIR/server_host"
}

# ── 5. обфускация ────────────────────────────────────────────────────────────
# НОВЫЙ профиль — только по явному --reconfigure. Иначе раскладываем
# существующий: он уже согласован с выданными клиентами, и перевыпуск оборвал
# бы связь всем сразу. Файл проверяется для КАЖДОГО слоя отдельно — общая
# проверка по чужому перевыпускала бы клиентов на пустом месте.
#
# Функция одна на реальный прогон и на --plan: два разных вычисления одного
# решения рано или поздно разойдутся, и план начнёт врать.
obf_mode() {  # obf_mode <файл профиля> → --apply | --reapply
    if [ "$RECONFIGURE" != 1 ] && [ -s "$1" ]; then echo --reapply; else echo --apply; fi
}

gen_obfuscation() {
    local mode; mode="$(obf_mode "$AWG_DIR/obfuscation.env")"
    if [ "$mode" = --reapply ]; then
        log "Профиль обфускации 2.0: применяется существующий (клиенты не трогаются)"
    else
        log "Профиль обфускации 2.0: preset=$PRESET template=${TEMPLATE:-default}"
    fi
    AWG_AZ_CONF="$AWG_DIR/${AZ_IFACE}.conf" AWG_VPN_CONF="$AWG_DIR/${VPN_IFACE}.conf" \
        "$DEST/awg-obfuscation.sh" --preset "$PRESET" ${TEMPLATE:+--template "$TEMPLATE"} --fp "$FP" --mtu "$MTU" ${HOST:+--host "$HOST"} "$mode"
}

# ── план: что сделает прогон, ничего при этом не делая ──────────────────────
# Порты и подсети считает тот же plan_services, режим профиля — тот же
# obf_mode. План не знает ничего сверх того, что знает реальный прогон.
plan_clients() {  # plan_clients <сервис…> → сколько конфигов выдано
    local svc n=0
    local -a f
    for svc in "$@"; do
        [ -d "$DATA_DIR/clients/$svc" ] || continue
        # Без find и без трубы: под pipefail ненулевой код find (подкаталог без
        # прав, файл, удалённый по истечении срока прямо во время обхода)
        # оборвал бы весь отчёт между заголовком и первым разделом — и молча,
        # его сообщение уже выброшено в /dev/null.
        f=( "$DATA_DIR/clients/$svc"/*-am.conf )
        [ -e "${f[0]}" ] && n=$(( n + ${#f[@]} ))
    done
    echo "$n"
}

guard_new_interfaces() {
    local -a targets=()
    if [ "$LAYER2" = 1 ]; then
        targets+=(--target "$AZ_IFACE" "$AZ_PORT" "$AZ_SUBNET" --target "$VPN_IFACE" "$VPN_PORT" "$VPN_SUBNET")
    fi
    if [ "$LAYER3" = 1 ]; then
        targets+=(--target "$AZ3_IFACE" "$AZ3_PORT" "$AZ3_SUBNET" --target "$VPN3_IFACE" "$VPN3_PORT" "$VPN3_SUBNET")
    fi
    python3 -B "$OVERLAY/bin/host_guard.py" fresh "${targets[@]}"
}

plan_report() {
    if [ ! -f "$SERVICES" ]; then
        log "План: ПЕРВАЯ УСТАНОВКА"
        if [ "$AWG_VER" != 2 ]; then log "  MTU 3.1 · $REQUEST_MTU3"; fi
        log "  Будет создано: интерфейсы слоя, случайные UDP-порты, ключи сервера,"
        log "  новый профиль обфускации."
        if [ "${AZ_HUB_WIZARD:-0}" = 1 ]; then
            plan_services
            guard_new_interfaces
            log "Автоматические порты при установке могут отличаться. Это только план."
        fi
        return 0
    fi

    # shellcheck disable=SC1090
    . "$SERVICES"
    # пересчитать порты и подсети ровно так же, как это сделает прогон;
    # plan_services только вычисляет, на диск не пишет
    # An update reuses services.env as-is. Replanning would invent a missing 3.x layer.
    if [ "$UPDATE" != 1 ] && ! plan_services >/dev/null 2>&1; then
        # молча показать старые значения значило бы соврать именно там,
        # где план и нужен
        log "⚠️ пересчитать порты и подсети не удалось — ниже текущие значения"
    fi

    local op
    if   [ "$MIGRATE" = 1 ];     then op="МИГРАЦИЯ РЕЖИМА"
    elif [ "$UPDATE" = 1 ];      then op="ОБНОВЛЕНИЕ КОДА"
    elif [ "$RECONFIGURE" = 1 ]; then op="НОВЫЙ ПРОФИЛЬ ОБФУСКАЦИИ"
    else                              op="ПОВТОРНЫЙ ПРОГОН"
    fi
    log "План: $op"
    if [ "${LAYER3:-0}" = 1 ]; then log "  MTU 3.x · ${MTU3:-1380}"; fi
    echo

    local n2 n3 m2 m3
    n2="$(plan_clients antizapret vpn)"
    n3="$(plan_clients antizapret3 vpn3)"
    m2="$(obf_mode "$AWG_DIR/obfuscation.env")"
    m3="$(obf_mode "$AWG_DIR/obfuscation3.env")"

    echo "  Не изменится:"
    if [ "${LAYER2:-1}" = 1 ]; then
        printf '    ✓ 2.0  %s / %s · порты %s/%s · подсети %s.0/24, %s.0/24\n' \
            "${AZ_IFACE:-?}" "${VPN_IFACE:-?}" "${AZ_PORT:-?}" "${VPN_PORT:-?}" "${AZ_SUBNET:-?}" "${VPN_SUBNET:-?}"
    fi
    if [ "${LAYER3:-0}" = 1 ]; then
        printf '    ✓ 3.x  %s / %s · порты %s/%s · подсети %s.0/24, %s.0/24\n' \
            "${AZ3_IFACE:-?}" "${VPN3_IFACE:-?}" "${AZ3_PORT:-?}" "${VPN3_PORT:-?}" "${AZ3_SUBNET:-?}" "${VPN3_SUBNET:-?}"
    fi
    if [ "${LAYER31:-0}" = 1 ]; then
        printf '    ✓ 3.1  %s / %s · порты %s/%s · подсети %s.0/24, %s.0/24\n' \
            "${AZ31_IFACE:-?}" "${VPN31_IFACE:-?}" "${AZ31_PORT:-?}" "${VPN31_PORT:-?}" "${AZ31_SUBNET:-?}" "${VPN31_SUBNET:-?}"
    fi
    echo "    ✓ ключи сервера и клиентов"
    if [ "$UPDATE" = 1 ]; then
        [ "${LAYER2:-1}" = 1 ] && echo "    ✓ профиль обфускации 2.0"
        [ "${LAYER3:-0}" = 1 ] && echo "    ✓ профиль обфускации 3.x"
        [ "${LAYER2:-1}" = 1 ] && echo "    ✓ конфиги клиентов: 2.0 — $n2"
        [ "${LAYER3:-0}" = 1 ] && echo "    ✓ конфиги клиентов: 3.x — $n3"
        [ "${LAYER31:-0}" = 1 ] && echo "    ✓ конфиги клиентов: 3.1 — $(plan_clients antizapret31 vpn31)"
    else
        [ "${LAYER2:-1}" = 1 ] && [ "$m2" = --reapply ] && \
            echo "    ✓ профиль обфускации 2.0 (применяется существующий)"
        [ "${LAYER3:-0}" = 1 ] && [ "$m3" = --reapply ] && \
            echo "    ✓ профиль обфускации 3.x (применяется существующий)"
        [ "$m2" = --reapply ] && [ "${LAYER2:-1}" = 1 ] && \
            echo "    ✓ конфиги клиентов 2.0: $n2 — пересоздаются с тем же содержимым"
        [ "$m3" = --reapply ] && [ "${LAYER3:-0}" = 1 ] && \
            echo "    ✓ конфиги клиентов 3.x: $n3 — пересоздаются с тем же содержимым"
    fi
    echo

    echo "  Изменится:"
    echo "    ! код слоя, юниты systemd, симлинки, бот"
    [ "${LAYER3:-0}" = 1 ] && echo "    ! датапас amneziawg-go, если вышла новая пиновая версия"
    if [ "$UPDATE" != 1 ]; then
        if [ "${LAYER2:-1}" = 1 ] && [ "$m2" = --apply ]; then
            echo "    ! профиль обфускации 2.0 — НОВЫЙ"
            echo "    ! конфиги клиентов 2.0: $n2 — все перестанут подключаться"
        fi
        if [ "${LAYER3:-0}" = 1 ] && [ "$m3" = --apply ]; then
            echo "    ! профиль обфускации 3.x — НОВЫЙ"
            echo "    ! конфиги клиентов 3.x: $n3 — все перестанут подключаться"
        fi
        [ "${LAYER2:-1}" = 1 ] && [ "$m2" = --reapply ] && \
            [ "${LAYER3:-0}" = 1 ] && [ "$m3" = --apply ] && \
            echo "    (слой 2.0 при этом не затрагивается)"
    fi
    echo

    echo "  НЕ будет сделано:"
    if [ "$UPDATE" = 1 ]; then
        echo "    ✗ перевыпуск профиля обфускации"
        echo "    ✗ пересоздание конфигов клиентов"
        echo "    ✗ смена портов и подсетей"
    else
        [ "$m2" = --reapply ] && echo "    ✗ перевыпуск профиля обфускации 2.0"
        [ "$m3" = --reapply ] && [ "${LAYER3:-0}" = 1 ] && \
            echo "    ✗ перевыпуск профиля обфускации 3.0"
        echo "    ✗ смена портов, подсетей и ключей"
    fi
    echo
    if [ "$UPDATE" != 1 ] && { [ "$m2" = --apply ] || \
       { [ "${LAYER3:-0}" = 1 ] && [ "$m3" = --apply ]; }; }; then
        log "⚠️ Затронутым клиентам придётся заново скачать и импортировать конфиг."
    else
        log "Переимпортировать конфиги никому не придётся."
    fi
    log "Это только план: ничего не изменено. Запусти ту же команду без --plan."
    return 0
}

require_integration_module() {
    local file="$1"
    if [[ ! -f $file || ! -s $file || ! -r $file || -L $file ]]; then
        err "Не удалось загрузить модуль установки: $file"
        return 1
    fi
}

load_integration_modules() {
    local file
    require_integration_module "$OVERLAY/bin/az_awg_kernel.sh" || return 1
    # shellcheck source=overlay/bin/az_awg_kernel.sh
    . "$OVERLAY/bin/az_awg_kernel.sh" || return 1
    if [[ -n "${COMPONENT_DEPS:-}" ]]; then return 0; fi

    require_integration_module "$OVERLAY/bin/az_awg_interfaces.sh" || return 1
    # shellcheck source=overlay/bin/az_awg_interfaces.sh
    . "$OVERLAY/bin/az_awg_interfaces.sh" || return 1
    if [[ $MIGRATE == 1 ]]; then
        require_integration_module "$OVERLAY/bin/az_awg_migration.sh" || return 1
        # shellcheck source=overlay/bin/az_awg_migration.sh
        . "$OVERLAY/bin/az_awg_migration.sh" || return 1
    fi
    for file in "${OVERLAY_MODULES[@]}" "$OVERLAY/bin/"{az_clients.py,awg_stats.py,awg-doctor.sh}; do
        require_integration_module "$file" || return 1
    done
}

main() {
    if [ -n "${COMPONENT_DEPS:-}" ]; then
        load_integration_modules || return 1
        export NEEDRESTART_MODE=l DEBIAN_FRONTEND=noninteractive
        umask 022
        case "$COMPONENT_DEPS" in
            2)
                if ! command -v awg >/dev/null || ! modinfo amneziawg >/dev/null 2>&1; then
                    install_awg
                else
                    python3 "$SIGPATCH" --install-dkms || return 1
                fi
                modprobe amneziawg ;;
            only31) install_awg_tools_only ;;
            31) command -v awg >/dev/null || apt-get install -y amneziawg-tools || install_awg ;;
            *) return 2 ;;
        esac
        command -v awg >/dev/null
        command -v awg-quick >/dev/null
        return
    fi
    if [ "$PREPARE_GO31" = 1 ]; then
        [ "$PLAN" = 0 ] || return 0
        # Отдельный путь со старого AWG2. Не запускаем DKMS, генерацию
        # профилей, reintegrate и перезапуск существующих интерфейсов.

        umask 022
        export NEEDRESTART_MODE=l
        if ! command -v amneziawg-go >/dev/null && { ! command -v make >/dev/null || ! command -v gcc >/dev/null; }; then
            apt-get update -qq
        fi
        install_awg3
        finish_engine 0
        return
    fi
    if [[ ${AZ_RESUMING:-0} == 1 ]]; then
        python3 -B "$OVERLAY/bin/az_first_install.py" check || return 1
        if [ -e "$AWG_DIR/obfuscation3.env" ]; then CLI_COOKIES=""; fi
    elif [ -n "$CLI_TRAILERS$CLI_COOKIES" ]; then
        if [ "$UPDATE$MIGRATE" != 00 ] || { [ "$AWG_VER" != 3 ] && [ "$AWG_VER" != both ]; } ||
           [ -e "$SERVICES" ] || [ -e "$AWG_DIR/obfuscation3.env" ] ||
           [ -e "$AWG_DIR/obfuscation3.meta" ] || compgen -G "$DATA_DIR/clients/*3/*-am.conf" >/dev/null; then
            err "Новые поля доступны при создании слоя 3.x. Для существующего профиля см. README."
            exit 2
        fi
    fi
    # По умолчанию создаём только 3.1. Старый профиль без полей 3.1
    # остаётся таким и при обновлении, и при перевыпуске его сигнатур.
    if [ "$UPDATE$MIGRATE" = 00 ] && [ "$AWG_VER" != 2 ] && [ ! -e "$AWG_DIR/obfuscation3.env" ]; then
        if { [[ ${AZ_RESUMING:-0} != 1 ]] && { [ -f "$AWG_DIR/antizapret-awg3.conf" ] || [ -f "$AWG_DIR/vpn-awg3.conf" ]; }; } ||
           compgen -G "$DATA_DIR/clients/*3/*-am.conf" >/dev/null; then
            err "Есть файлы 3.x без профиля. Восстановите obfuscation3.env перед продолжением."
            return 1
        fi
        if [ "${CLI_TRAILERS:-on}" != on ]; then
            err "Новый профиль использует AWG 3.1 с RandomTrailers=on. Для старых клиентов выберите AWG2."
            return 2
        fi
        CLI_TRAILERS=on
        CLI_COOKIES="${CLI_COOKIES:-on}"
        echo "Новый профиль 3.1 (antizapret3 и vpn3)   RandomTrailers=$CLI_TRAILERS   DisableCookies=$CLI_COOKIES"
    fi
    # План строится ДО любых действий и ничего не меняет.
    if [ "$PLAN" = 1 ]; then
        plan_report
        return 0
    fi
    # --plan остаётся автономным. Для применения загружаем код из той же
    # поставки до первой записи, в том числе при повторе после обрыва.
    load_integration_modules || return 1
    local base_settings=""
    if [ "$MIGRATE" = 0 ] && [ -f "$SERVICES" ]; then
        base_settings="$(python3 -B "$OVERLAY/bin/host_guard.py" awg-base)" || return 1
    fi
    python3 -B "$OVERLAY/bin/host_guard.py" dropins || return 1
    # ── МИГРАЦИЯ старых режимов
    if [ "$MIGRATE" = 1 ]; then
        install_awg
        python3 -IB "$OVERLAY/bin/az_kmod.py" --install || return 1
        deploy_overlay
        do_migrate
        return
    fi

    # ── режим ОБНОВЛЕНИЯ: только код/сервисы/самовосстановление. НЕ трогаем
    #    обфускацию, порты, серверные и клиентские конфиги.
    if [ "$UPDATE" = 1 ]; then
        log "Обновление слоя AmneziaWG (код и сервисы; конфиги, порты и обфускация НЕ меняются)"
        # У работающего AWG2 сохраняем пакет и загруженный модуль.
        # Подготовка исходников к будущему обновлению ядра не перезапускает VPN.
        if command -v awg >/dev/null && command -v awg-quick >/dev/null; then
            if ! grep -Eq "^LAYER2=['\"]?0" "$SERVICES"; then
                python3 "$SIGPATCH" --install-dkms || return 1
                patch_kmod_src || err "Проверьте совместимость DKMS перед обновлением ядра"
            fi
        else
            install_awg
        fi
        if ! grep -Eq "^LAYER2=['\"]?0" "$SERVICES"; then audit_kernel; fi
        deploy_overlay
        # Датапас слоя 3.0 раньше не обновлялся ВООБЩЕ: install_awg3 отсюда не
        # вызывался, а на полном прогоне выходил по «бинарник есть». В сумме два
        # независимых блокиратора — amneziawg-go навсегда оставался той версии,
        # с которой сервер поставили, сколько бы раз ни запускали --update.
        if [ -f "$SERVICES" ] && grep -q '^LAYER3=1' "$SERVICES" 2>/dev/null; then
            install_awg3
            if [ -n "${AWG_GO_STAGE:-}" ]; then
                # shellcheck disable=SC1090
                . "$SERVICES"
                local i failed=0
                local -a active=()
                local -a tunnels=("${AZ3_IFACE:-antizapret-awg3}" "${VPN3_IFACE:-vpn-awg3}")
                if [ "${LAYER31:-0}" = 1 ]; then tunnels+=("$AZ31_IFACE" "$VPN31_IFACE"); fi
                for i in "${tunnels[@]}"; do
                    systemctl is-enabled "awg3@$i" >/dev/null 2>&1 ||
                        systemctl is-active --quiet "awg3@$i" || continue
                    active+=("$i")
                    if ! systemctl restart "awg3@$i"; then
                        err "Не удалось перезапустить awg3@$i"
                        failed=1
                    fi
                done
                finish_engine "$failed" "${active[@]}" || return 1
            fi
        fi
        if [ -f "$SERVICES" ]; then
            # shellcheck disable=SC1090
            . "$SERVICES"
            if [ "${MODE:-replace}" != parallel ]; then
                log "⚠️ Обнаружен старый режим '${MODE:-replace}'. Он продолжит работать,"
                log "   но рекомендуется миграция на parallel (ваниль не трогается,"
                log "   совместимость с админ-панелями): install.sh --migrate"
            fi
        fi
        # Самовосстановление запускается штатным hook после обновления AntiZapret.
        log "✅ Код обновлён. Обфускация и клиенты не тронуты."
        return
    fi

    # ── свежая установка / реконфигурация
    if [ -f "$SERVICES" ]; then
        # shellcheck disable=SC1090
        local cur_mode; cur_mode="$(. "$SERVICES" 2>/dev/null; echo "${MODE:-replace}")"
        if [ "$cur_mode" != parallel ]; then
            err "Установлен старый режим '$cur_mode'. Сначала миграция: install.sh --migrate"
            err "(она сохранит ключи клиентов; конфиги нужно будет раздать заново)"
            exit 1
        fi
    fi
    log "Слой AmneziaWG поверх AntiZapret (parallel: ваниль не трогается), версии: $AWG_VER"
    local first=0 before="" answer
    if [ "${AZ_EXPECT_FRESH:-0}" = 1 ] && [ -e "$SERVICES" ]; then
        err "AWG уже установлен. Откройте мастер заново."; return 1
    fi
    if [ ! -f "$SERVICES" ]; then
        first=1
        plan_services
        if [ -t 0 ] && [ "${AZ_HUB_WIZARD:-0}" = 1 ]; then
            if [ -t 2 ] && [ "${TERM:-}" != dumb ] && [ -f "$OVERLAY/bin/az_console.py" ]; then
                local report
                report="$(guard_new_interfaces)" || return 1
                local -a lines=()
                mapfile -t lines <<<"${report##*Новые интерфейсы}"
                answer="$(python3 -B "$OVERLAY/bin/az_prompt.py" review "План установки AWG" "Установить AWG" \
                    "Проверка сервера пройдена. Новые интерфейсы" "${lines[@]}" \
                    "Проверьте внешний firewall. Остальные службы и порты проверим после установки.")" || return 2
            else
                guard_new_interfaces
                answer="$(python3 -B "$OVERLAY/bin/az_prompt.py" confirm "Установить указанные компоненты AWG?" y)" || return 2
            fi
            case "$answer" in да|Да|ДА|д|Д|y|Y|yes|YES) ;; *)
                if [[ -n ${AZ_HUB_INSTALL_LOG:-} ]]; then
                    local stage=both
                    if [[ $AWG_VER != both ]]; then stage="awg$AWG_VER"; fi
                    python3 -B "$OVERLAY/bin/az_install_report.py" mark "$stage" cancel || true
                fi
                log "Отменено без установки AWG"; return 2 ;; esac
        fi
        [ ! -e "$SERVICES" ] || { err "План изменился. Запустите мастер повторно."; return 1; }
        guard_new_interfaces
        before="$(python3 -B "$OVERLAY/bin/host_guard.py" snapshot)"
    fi
    # kernel-модуль нужен только слою 2.0; для чистого 3.0 его не ставим
    case "$AWG_VER" in
        2|both) install_awg ;;
        3)      apt-get install -y -qq amneziawg-tools >/dev/null 2>&1 || install_awg ;;
    esac
    install_qr
    case "$AWG_VER" in 2|both) audit_kernel ;; esac
    case "$AWG_VER" in 3|both) install_awg3 ;; esac
    if [ "$first" = 1 ]; then
        # Package installation can take minutes. Recheck the exact approved allocation.
        guard_new_interfaces
    else
        plan_services
    fi
    deploy_overlay
    write_services
    resolve_host

    # Код 3 от обфускатора значит «в файлы легло, до туннеля не доехало». При
    # установке это ожидаемо: юниты ставит и запускает switch_services* СРАЗУ
    # ниже, там профиль и доедет. Валить установку из-за этого нельзя, но и
    # глотать молча — тоже: если switch_services тоже не справится, он скажет.
    if [ "$LAYER2" = 1 ]; then
        build_interfaces
        gen_obfuscation || { _orc=$?; [ "$_orc" = 3 ] || exit "$_orc"; }
        switch_services
    fi
    if [ "$LAYER3" = 1 ]; then
        build_interfaces3
        gen_obfuscation3 || { _orc=$?; [ "$_orc" = 3 ] || exit "$_orc"; }
        switch_services3
    fi

    # DNS-view для подсетей обоих слоёв. Здесь, а не только в switch_services:
    # при установке одного лишь слоя 3.0 тот вообще не вызывается.
    # Без глушилки: шаг, который умеет тихо не сработать, и вызов, который это
    # проглатывает, — так пропажа DNS-view и прожила незамеченной.
    "$DEST/awg-knot-view.sh" || err "DNS: view для подсетей слоя не добавлены (см. вывод выше)"

    # синхронизируем существующих клиентов с текущим профилем обфускации
    # (у сервера и клиентов S/H/I обязаны совпадать, иначе не будет handshake)
    # Отказ здесь НЕ должен ронять прогон: сервер уже переехал на новый профиль,
    # и аварийный выход сделал бы только хуже. Но и молчать нельзя — это самый
    # разрушительный из возможных отказов: сервер на новом профиле, клиенты на
    # старом, то есть не подключается никто. Раньше вывод уходил в /dev/null, а
    # `|| true` съедал код, и прогон допечатывал «Готово».
    if ! "$DEST/client-awg.sh" regen-all; then
        _regen_failed=1
        err "конфиги клиентов НЕ пересозданы, а сервер уже на новом профиле."
        err "Это значит, что сейчас не подключится никто. Запусти вручную:"
        err "    awg-client regen-all"
        err "и раздай клиентам обновлённые конфиги."
    fi
    echo
    if [ "$first" = 1 ]; then
        python3 -B "$OVERLAY/bin/host_guard.py" verify <<<"$before"
        log "Проверены прежние службы и слушающие порты."
    fi
    log "Готово. Клиенты:"
    [ "$LAYER2" = 1 ] && {
        log "  awg-client add myphone antizapret    # 2.0, split-routing"
        log "  awg-client add laptop  vpn           # 2.0, полный туннель"; }
    [ "$LAYER3" = 1 ] && {
        log "  awg-client add myphone antizapret3   # 3.x, split-routing"
        log "  awg-client add laptop  vpn3          # 3.x, полный туннель"; }
    log "Проверка связности: awg-doctor"
    # Ненулевой код в самом конце: всё сказано, подсказки напечатаны, но для
    # автоматики этот прогон обязан считаться неуспешным.
    [ "$_regen_failed" = 0 ] || return 1
}
main
