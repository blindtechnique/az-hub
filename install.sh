#!/usr/bin/env bash
# install.sh — установка AZ-Hub с AmneziaWG 2.0 и 3.1, Telegram-ботом и VLESS Reality.
#
# Выполняйте команды от root из полной копии выбранной ветки проекта.
# На чистом VPS сначала bash install.sh --check-base, установите AntiZapret, проверьте SSH
# после перезагрузки. Если AntiZapret уже работает, пропустите этот шаг.
# bash install.sh позволяет выбрать AWG 2.0, AWG 3.1 и VLESS Reality
#   --menu                      консоль AZ Hub
#   --schedule                  расписания и отчёты
#   --backup                    оба архива и restore.txt для переноса
#   --recover                   восстановить чистый VPS из двух архивов в /root
#   --recover --plan            проверить архивы без установки
# в любом сочетании. На действующем сервере открывается меню управления.
#
#   --check                     показать службы, порты и настройки подсетей без изменений
#   --check-base                проверить чистый VPS до установки AntiZapret
#   --check-base-update         сверить код AntiZapret без запуска setup.sh
#   --install-base              установить закреплённую версию AntiZapret
# Страница подключения (работает и без VLESS):
#   --page                      настройка HTTPS и отдельной службы страницы
#   --home [--on|--off]         установить или переключить заглушку на HTTPS 443
#   --page --off                прекратить новую выдачу, сохранить прежние ссылки
#   --page-tools                обновить управление клиентами и бота
# Отдельный модуль VLESS:
#   --vless                     мастер установки в терминале
#   --vless-tools               статистика, Доктор и бот без обновления AWG
#   --vless-settings            меню настроек или аргументы az-vless settings
#   --vless-https               публикация подписок через HTTPS
#   --vless-update --disconnect [файл Xray]  адресное завершение потоков (предварительная сборка)
#   --vless-update              обновление модуля с --xray и --sha256
#   --vless-remove              отключение модуля с сохранением состояния
# Флаги слоя AmneziaWG:
#   --awg31                     новый слой awg3 с RandomTrailers и DisableCookies
#   --disable-cookies on|off|omit   для нового профиля. По умолчанию обе опции 3.1 включены
#   --preset3 X        пресет обфускации ОТДЕЛЬНО для слоя 3.1 (по умолчанию —
#                      тот же, что у 2.0). Пресеты router и low объявлены без
#                      header protection. Для полного набора выберите medium или выше.
#   --template3 Y      мимикрия отдельно для слоя 3.1
#   --awg3-ports A,V   порты слоя 3.1 вручную (antizapret3,vpn3)
#   --awg3-mtu N       MTU при первой установке 3.1 (1280–1420, по умолчанию 1380)
#   --awg-ports A,V    зафиксировать порты вручную (antizapret,vpn),
#                      по умолчанию — рандомные свободные с закреплением
#   --awg 2|3.1|both   какие версии протокола ставить (по умолчанию спросит).
#                      3.1 поднимается ОТДЕЛЬНЫМИ интерфейсами и не мешает 2.0
#   --preset X --template Y --fp Z   обфускация без вопросов
#   --no-bot           не спрашивать про Telegram-бота
#   --plan             показать, что сделает прогон, и ничего не делать
#   --safe-update     резервная копия, обновление без вопросов и проверка
#   --update           обновить код/бот/самовосстановление БЕЗ смены обфускации,
#                      портов и клиентов (существующие клиенты не ломаются)
#   --reconfigure      переспросить параметры заново (генерирует НОВЫЙ профиль
#                      обфускации → клиентам нужно переимпортировать конфиги;
#                      порты при этом НЕ меняются)
#   --ports [--plan]   посмотреть или сменить рабочие UDP-порты с подтверждением
#   --mimic31          сменить домен клиентской мимикрии 3.1
#   --endpoints        выбрать адрес выдачи отдельно для 2.0 и 3.1
#   --endpoint2 HOST / --endpoint31 HOST с --endpoints или --add31
#                      домен, IPv4 или auto (адрес из AntiZapret)
#                      старые файлы меняются только с подтверждением
#   --add31 [--plan] [--ports31 PORT,PORT] [--preset31 medium] [--defaults]
#                      добавить 3.1 без перенастройки AWG2, сохранить бота
#   --migrate          миграция со старых режимов replace/keep на parallel
#                      (ключи клиентов сохраняются, конфиги нужно раздать заново)
#   --install-bot [T A]  доустановить Telegram-бот ПОСЛЕ установки слоя.
#                      Введите токен скрыто или используйте --bot-token-stdin.
#   --bot-token-stdin  прочитать одну строку со стандартного ввода для --install-bot
#   --bot-token X      прежний способ. Токен может быть виден в списке процессов.
#   --bot-admins X     chat_id админов через запятую. Сам по себе, без
#                      --install-bot, меняет ТОЛЬКО список админов и
#                      перезапускает бота — переустановка не нужна.
#                      Список заменяется целиком: перечисляй всех, включая себя.
#   --remove-bot       удалить только Telegram-бот (слой AmneziaWG остаётся)
#   --uninstall        план, резервная копия и удаление AZ Hub. Только план — добавить --plan
#
# Запуск БЕЗ флагов на сервере с уже установленным слоем показывает меню:
# переустановка / новая обфускация / бот / обновление / удаление. Без
# терминала (автоматизация) выполняется безопасное обновление (--update).
set -euo pipefail

# Do not fall through to bootstrap, migrations or ordinary install with mixed options.
for option in "$@"; do
    if [[ $option == --uninstall ]]; then
        if [[ $# == 2 && $1 == --plan && $2 == --uninstall ]]; then
            set -- --uninstall --plan
        fi
        if [[ $1 != --uninstall || $# -gt 2 || ( $# == 2 && $2 != --plan && $2 != --rollback ) ]]; then
            echo "Используйте --uninstall отдельно, с --plan или --rollback" >&2
            exit 2
        fi
        shift
        exec python3 -IB "$(dirname "${BASH_SOURCE[0]:-$0}")/overlay/bin/az_uninstall.py" "$@"
    fi
done

# Dispatch before any AWG setup, downloads, migration or service management.
case "${1:-}" in
    --menu|--schedule|--identities)
        exec python3 -IB "$(dirname "${BASH_SOURCE[0]}")/overlay/bin/az_schedule.py" "$@"
        ;;
    --backup)
        shift
        exec python3 -B "$(dirname "${BASH_SOURCE[0]}")/overlay/bin/az_backup.py" bundle "$@"
        ;;
    --check-base-update)
        [[ $# == 1 ]] || { echo "--check-base-update запускается отдельно" >&2; exit 2; }
        exec python3 -IB "$(dirname "${BASH_SOURCE[0]}")/overlay/bin/az_setup_runner.py" review-base
        ;;
    --check-base)
        [[ $# == 1 ]] || { echo "--check-base запускается отдельно" >&2; exit 2; }
        exec python3 -B "$(dirname "${BASH_SOURCE[0]}")/overlay/bin/host_guard.py" base
        ;;
    --check)
        [[ $# == 1 ]] || { echo "--check запускается отдельно" >&2; exit 2; }
        exec python3 -B "$(dirname "${BASH_SOURCE[0]}")/overlay/bin/host_guard.py" inventory
        ;;
    --hub-backup)
        shift
        exec python3 -B "$(dirname "${BASH_SOURCE[0]}")/overlay/bin/az_backup.py" "$@"
        ;;
    --home)
        shift
        exec python3 -B "$(dirname "${BASH_SOURCE[0]}")/vless/page_setup.py" --home "$@"
        ;;
    --page)
        shift
        exec python3 -B "$(dirname "${BASH_SOURCE[0]}")/vless/page_setup.py" "$@"
        ;;
    --page-tools)
        exec python3 -B "$(dirname "${BASH_SOURCE[0]}")/vless/management.py" "$@"
        ;;
    --vless-tools)
        shift
        exec python3 "$(dirname "${BASH_SOURCE[0]}")/vless/management.py" "$@"
        ;;
    --vless-https)
        shift
        exec bash "$(dirname "${BASH_SOURCE[0]}")/vless/https.sh" "$@"
        ;;
    --vless|--vless-update|--vless-settings|--vless-remove)
        action=${1#--vless}
        action=${action#-}
        shift
        module="$(dirname "${BASH_SOURCE[0]}")/vless/manage.py"
        [[ -f "$module" ]] || { echo "Для VLESS запустите install.sh из полной копии проекта" >&2; exit 2; }
        if [[ $action == update && ${1:-} == --disconnect ]]; then
            shift
            exec python3 -I "$(dirname "$module")/disconnect.py" "$@"
        fi
        if [[ $# == 0 && -t 0 && ( -z $action || $action == settings ) ]]; then
            exec python3 "$(dirname "$module")/setup_vless.py" "${action:-install}"
        fi
        if [[ $action == settings && -x /usr/local/bin/az-vless ]]; then
            exec /usr/local/bin/az-vless settings "$@"
        fi
        exec python3 "$module" "${action:-install}" "$@"
        ;;
esac

REPO_URL="https://github.com/blindtechnique/az-hub"
# An explicit channel wins. Keep the installed channel on subsequent updates.
REPO_BRANCH="${AWG_REPO_BRANCH:-}"
# Direct execution from a local checkout should follow that checkout.
checkout=""
if [[ -z "$REPO_BRANCH" && -f "${BASH_SOURCE[0]:-}" ]]; then
    checkout="$(dirname "${BASH_SOURCE[0]}")"
    if [[ -e "$checkout/.git" && -f "$checkout/overlay/bin/component_bundle.py" ]]; then
        REPO_BRANCH="$(python3 -IB "$checkout/overlay/bin/component_bundle.py" --checkout-channel)"
    elif [[ -e "$checkout/.git" ]]; then
        REPO_BRANCH="$(git -C "$checkout" branch --show-current 2>/dev/null || true)"
    fi
fi
if [[ -z "$REPO_BRANCH" && -s /opt/antizapret-awg/.layer-branch ]]; then
    REPO_BRANCH="$(cat /opt/antizapret-awg/.layer-branch)"
fi
DATA_DIR=/opt/antizapret-awg
if [[ -f "$DATA_DIR/.state-v1" ]]; then DATA_DIR=/var/lib/az-hub/state; fi
if [[ -z "$REPO_BRANCH" && -s "$DATA_DIR/.hub-channel" ]]; then
    REPO_BRANCH="$(cat "$DATA_DIR/.hub-channel")"
fi
if [[ -z "$REPO_BRANCH" && -n "${checkout:-}" && ! -e "$checkout/.git" &&
      -f "$checkout/overlay/bin/archive-revision.txt" && -f "$checkout/overlay/bin/component_bundle.py" ]]; then
    REPO_BRANCH="$(python3 -IB "$checkout/overlay/bin/component_bundle.py" --archive-channel 2>/dev/null || true)"
fi
REPO_BRANCH="${REPO_BRANCH:-alpha}"
[[ "$REPO_BRANCH" =~ ^[a-zA-Z0-9][a-zA-Z0-9._/-]*$ ]] || exit 2
export AWG_REPO_BRANCH="$REPO_BRANCH"
echo "Канал установки: $REPO_BRANCH" >&2
UPSTREAM_REPO="https://github.com/GubernievS/AntiZapret-VPN.git"
DEST="/opt/antizapret-awg"
STATE="$DATA_DIR/install-state.env"

INSTALL_BASE=0; NO_BOT=0; RECONFIGURE=0; UPDATE=0; MIGRATE=0; PLAN=0
INSTALL_BOT=0; REMOVE_BOT=0; UNINSTALL=0
CLI_PRESET=""; CLI_TEMPLATE=""; CLI_FP=""; CLI_PORTS=""
# Слой 3.1 настраивается отдельно: у него своя обфускация и свои порты. Пусто
# означает «взять как у 2.0» — так ведут себя все установки, сделанные раньше.
CLI_PRESET3=""; CLI_TEMPLATE3=""; CLI_PORTS3=""
# какие версии протокола поднимать: 2 | 3 | both
CLI_AWG_VER=""
CLI_BOT_TOKEN=""; CLI_BOT_ADMINS=""; BOT_TOKEN_STDIN=0

# ── самозагрузка (curl|bash): клонируем и re-exec, с защитой от зацикливания ──
SELF="${BASH_SOURCE[0]:-$0}"
SELF_DIR="$(cd "$(dirname "$SELF")" 2>/dev/null && pwd || echo /nonexistent)"
if [ ! -f "$SELF_DIR/patches/antizapret-awg-integration.sh" ]; then
    if [ -n "${AWG_NO_BOOTSTRAP:-}" ]; then
        echo "[bootstrap] неполная структура репозитория." >&2; exit 1
    fi
    echo "[bootstrap] клонирую репозиторий…"
    command -v git >/dev/null 2>&1 || { apt-get update -y && apt-get install -y git; }
    BOOT_DIR="$(mktemp -d)"
    git clone --depth 1 --branch "$REPO_BRANCH" "$REPO_URL" "$BOOT_DIR/repo"
    # Защита от CRLF: если файлы попали в репозиторий с Windows-машины, каждая
    # строка кончается на \r, и bash падает уже на первой — «: invalid option
    # nameset: pipefail». Чистим то, что будем исполнять и раскладывать.
    find "$BOOT_DIR/repo" -type f \( -name '*.sh' -o -name '*.py' -o -name '*.service' \
        -o -name '*.timer' -o -name '*.conf' -o -name '*.template' \) \
        -exec sed -i 's/\r$//' {} + 2>/dev/null || true
    exec env AWG_NO_BOOTSTRAP=1 bash "$BOOT_DIR/repo/install.sh" "$@"
fi
REPO_DIR="$SELF_DIR"
if [[ ${1:-} == --recover ]]; then
    shift
    exec python3 -B "$REPO_DIR/overlay/bin/az_recover.py" "$@"
fi
if [[ $# == 0 && -t 0 ]] &&
   { [[ -f /var/lib/az-hub/recovery/state.json ]] ||
     { [[ ! -e /root/antizapret/client.sh ]] && compgen -G '/root/backup*.tar.gz*' >/dev/null && compgen -G '/root/hub*.tar.gz*' >/dev/null; }; }; then
    echo "Найден комплект восстановления. Запустите bash install.sh --recover или --recover --plan."
    echo "При незавершённом переносе используйте bash /var/lib/az-hub/recovery/project/install.sh --recover"
    exit 0
fi
# Mirrors advertise rollback and AWG_UPDATE_RESULT to the Telegram worker.
# AWG_SAFE_UPDATE_API=1
if [[ ${1:-} == --safe-update ]]; then
    [ "$#" = 1 ] || { echo "--safe-update запускается отдельно" >&2; exit 2; }
    exec python3 -B "$REPO_DIR/overlay/bin/safe_update.py" "$REPO_DIR"
fi
for arg in "$@"; do
    if [ "$arg" = --add31 ] || [ "$arg" = --endpoints ] || [ "$arg" = --ports ] || [ "$arg" = --mimic31 ]; then
        export AWG_REPO_BRANCH="$REPO_BRANCH"
        exec python3 -B "$REPO_DIR/overlay/bin/parallel31.py" "$@"
    fi
done

CLI_TRAILERS=""; CLI_COOKIES=""; CLI_MTU3=""
SETUP_MENU=0
if [ "$#" = 0 ]; then SETUP_MENU=1; fi
while [ $# -gt 0 ]; do
    case "$1" in
        --install-base) INSTALL_BASE=1; shift ;;
        --update) UPDATE=1; shift ;;
        --plan) PLAN=1; shift ;;
        --migrate) MIGRATE=1; shift ;;
        --install-bot)
            INSTALL_BOT=1; shift
            # опциональные позиционные: токен и chat_id (если не начинаются с --)
            if [ $# -gt 0 ] && [ "${1#--}" = "$1" ]; then CLI_BOT_TOKEN="$1"; shift; fi
            if [ $# -gt 0 ] && [ "${1#--}" = "$1" ]; then CLI_BOT_ADMINS="$1"; shift; fi ;;
        --remove-bot) REMOVE_BOT=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --bot-token-stdin) BOT_TOKEN_STDIN=1; shift ;;
        --bot-token)
            [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || { echo "Не указан токен" >&2; exit 2; }
            CLI_BOT_TOKEN="$2"; shift 2 ;;
        --bot-admins) CLI_BOT_ADMINS="$2"; shift 2 ;;
        --awg-ports) CLI_PORTS="${2:-}"; [[ -n "$CLI_PORTS" ]] || { echo "--awg-ports требует два порта" >&2; exit 2; }; shift 2 ;;
        --awg3-ports) CLI_PORTS3="${2:-}"; [[ -n "$CLI_PORTS3" ]] || { echo "--awg3-ports требует два порта" >&2; exit 2; }; shift 2 ;;
        --awg3-mtu)
            [[ ${2:-} =~ ^1[0-9]{3}$ ]] && (( $2 >= 1280 && $2 <= 1420 )) || {
                echo "--awg3-mtu ожидает число от 1280 до 1420" >&2; exit 2
            }
            CLI_MTU3="$2"; shift 2 ;;
        --awg31) CLI_TRAILERS=on; CLI_COOKIES=on; shift ;;
        --random-trailers|--disable-cookies)
            case "${2:-}" in on|off|omit) ;; *) echo "$1 ожидает on, off или omit" >&2; exit 2 ;; esac
            if [ "$1" = --random-trailers ]; then CLI_TRAILERS="$2"; else CLI_COOKIES="$2"; fi
            shift 2 ;;
        --preset3) CLI_PRESET3="$2"; shift 2 ;;
        --template3) CLI_TEMPLATE3="$2"; shift 2 ;;
        --no-bot) NO_BOT=1; shift ;;
        --reconfigure) RECONFIGURE=1; shift ;;
        --awg)
            case "${2:-}" in
                2|2.0) CLI_AWG_VER=2 ;;
                3|3.1) CLI_AWG_VER=3 ;;
                both) CLI_AWG_VER=both ;;
                *) echo "--awg ожидает 2, 3.1 или both" >&2; exit 2 ;;
            esac
            shift 2 ;;
        --preset) CLI_PRESET="$2"; shift 2 ;;
        --template) CLI_TEMPLATE="$2"; shift 2 ;;
        --fp) CLI_FP="$2"; shift 2 ;;
        --keep-wireguard)  # legacy: parallel теперь единственный режим
            echo "[install] --keep-wireguard устарел: параллельный режим теперь единственный." >&2
            shift ;;
        # Справка — это ШАПКА файла, а не все его комментарии: ниже по файлу
        # идут заметки для читателя кода, и владелец получал их вместо справки,
        # начиная с обрубленного шебанга.
        -h|--help) awk 'NR==1||/^# *SPDX-/{next} /^#/{sub(/^# ?/,"");print;next} {exit}' "$0"; exit 0 ;;
        *) echo "Неизвестный флаг: $1" >&2; exit 2 ;;
    esac
done

if [[ "$BOT_TOKEN_STDIN" == 1 ]]; then
    if [[ "$INSTALL_BOT" != 1 || -n "$CLI_BOT_TOKEN" ]]; then
        echo "Используйте --bot-token-stdin только с --install-bot и без токена в аргументах." >&2
        exit 2
    fi
    if [[ "$PLAN" == 0 ]]; then
        IFS= read -rs CLI_BOT_TOKEN || [[ -n "$CLI_BOT_TOKEN" ]] || { echo "Нет токена на stdin" >&2; exit 2; }
        [[ "$CLI_BOT_TOKEN" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]] || { echo "Неверный формат токена" >&2; exit 2; }
    fi
elif [[ -n "$CLI_BOT_TOKEN" ]]; then
    echo "Токен в аргументах виден в списке процессов. Используйте скрытый ввод или --bot-token-stdin." >&2
fi

# Remember the invocation before the wizard or resume fills CLI_BOT_TOKEN.
OFFER_BOT_APPROVAL=0
if [ -z "$CLI_BOT_TOKEN" ] && [ "$BOT_TOKEN_STDIN" = 0 ] && [ "$UPDATE" = 0 ]; then
    OFFER_BOT_APPROVAL=1
fi

[ "$(id -u)" = 0 ] || { echo "Запускать под root (sudo)"; exit 1; }
log() { printf '\033[1;35m[install]\033[0m %s\n' "$*"; }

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

base_installed() {
    # надёжный признак установленного AntiZapret — его ключевые файлы
    # (не зависим от формата вывода systemctl, который подводил на свежих серверах)
    [ -f /root/antizapret/client.sh ] || [ -f /root/antizapret/up.sh ]
}

layer_installed() { [ -f /etc/amnezia/amneziawg/services.env ]; }

# зарезервировано ванилью: WG 51443/51080, «-am» редирект 52443/52080, резерв WG
# 540/580, резерв OpenVPN 80/443/504/508, реальный OpenVPN 50080/50443, 1194, 53, 22
RESERVED_PORTS="22 53 80 443 504 508 540 580 1194 50080 50443 51080 51443 52080 52443"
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

# ════════════════════════════════════════════════════════════════════════════
#  ШАГ 2: слой AmneziaWG параллельно установленному AntiZapret (без перезагрузки)
# ════════════════════════════════════════════════════════════════════════════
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
    FINAL_STATE="$STATE"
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
    AZ_PORT_CHOICE="${values[8]}"; VPN_PORT_CHOICE="${values[9]}"
    AZ3_PORT_CHOICE="${values[10]}"; VPN3_PORT_CHOICE="${values[11]}"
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
    if [ -n "$BOT_TOKEN" ]; then CLI_BOT_TOKEN="$BOT_TOKEN"; fi
    install_plan write "$STATE" "${values[@]:0:8}" "$BOT_INSTALL" "$BOT_ADMINS" || return 2
}

publish_choices() {
    [ -n "${PENDING_STATE:-}" ] || return 0
    install_plan publish "$FINAL_STATE" "$PENDING_STATE" || return 2
    rm -f -- "$PENDING_STATE"
    if [ -z "${AZ_HUB_INSTALL_LOG:-}" ]; then trap - EXIT; fi
    PENDING_STATE=""
    STATE="$FINAL_STATE"
}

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
    rm -f "$DEST/bot/"{archive_core,archive_bridge,backup_restore,bot_schedule,bot_notifications,notify_sources,telegram_store,bot_admins,bot_components,bot_doctor,bot_jobs,bot_keyboard,client_card,client_creation,client_devices,client_list,client_limits,profile_files,profile_status,client_routes,message_format,bot_info,profile_actions,legacy_clients,client_groups,registry_reader,client_sharing,page_appearance,antizapret_settings,protocol_settings,awg_settings,vless_settings,vless_clients,bot_updates,hub_update,update_install,update_recovery,vless_delivery,awg_bot}.py
    [ -f "$STATE" ] && sed -i "s#^AWG_BOT_INSTALL=.*#AWG_BOT_INSTALL='0'#" "$STATE" 2>/dev/null || true
    log "✅ Бот удалён. Вернуть: bash install.sh --install-bot"
}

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
    AWG_REPO_BRANCH="$REPO_BRANCH" bash "$REPO_DIR/patches/antizapret-awg-integration.sh" --update
    setup_stats
    AWG_REPO_BRANCH="$REPO_BRANCH" python3 -B "$REPO_DIR/overlay/bin/parallel31.py" --refresh-bot
    if [ "$parallel" = 0 ]; then
        log "Сохранён старый режим. Для отдельных адресов и 3.1 нужна миграция --migrate."
    elif [ -t 0 ]; then
        configure_endpoints
    fi
    echo
    [ "${AWG_VERIFY_UPDATE:-0}" = 1 ] && return 0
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

# --plan: рассказать, не делая. Отдельная точка входа, потому что обычный
# путь main() по дороге к слою успевает и почистить устаревшие юниты, и уйти
# в --update/--migrate — то есть сделать настоящую работу вместо отчёта.
plan_entry() {
    local nope=""
    [ "$UNINSTALL" = 1 ]    && nope="--uninstall"
    [ "$INSTALL_BASE" = 1 ] && nope="--install-base"
    [ "$INSTALL_BOT" = 1 ]  && nope="--install-bot"
    [ "$REMOVE_BOT" = 1 ]   && nope="--remove-bot"
    if [ -n "$nope" ]; then
        # Молча проигнорировать флаг нельзя: пользователь ждал бы отчёта,
        # а получил бы отчёт про другое.
        log "--plan не умеет показывать $nope: у этой операции нет отчёта"
        log "Запусти её без --plan — или убери $nope, чтобы увидеть план слоя"
        return 2
    fi
    if ! base_installed; then
        log "AntiZapret не обнаружен — слой ставить не на что."
        log "План: сначала база (--install-base, затем ручная перезагрузка),"
        log "затем запусти этот же скрипт с выбранными параметрами слоя."
        return 0
    fi
    if [ "$UPDATE" = 1 ]; then
        # The updater keeps installed layers, including az-awg2 without AWG_VER.
        bash "$REPO_DIR/patches/antizapret-awg-integration.sh" --update --plan
        return
    fi
    awg_layer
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
    if [ "$installed" = 1 ]; then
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

main() {
    FIRST_INSTALL=0; PENDING_STATE=""; RESUMING=0
    FIRST_RECORD="/etc/amnezia/amneziawg/.az-hub-first.json"
    FIRST_TOOL="$REPO_DIR/overlay/bin/az_first_install.py"
    local installed=0 ports end
    if layer_installed; then installed=1; fi
    ports="$(install_plan preflight "$STATE" "$CLI_AWG_VER" "$CLI_PRESET" "$CLI_TEMPLATE" \
        "$CLI_PRESET3" "$CLI_TEMPLATE3" "$CLI_FP" "$CLI_PORTS" "$CLI_PORTS3" "$RESERVED_PORTS" \
        "$installed" "$CLI_TRAILERS$CLI_COOKIES$CLI_MTU3" \
        "$UPDATE$MIGRATE$INSTALL_BASE$UNINSTALL$INSTALL_BOT$REMOVE_BOT" "$PLAN")" || exit 2
    IFS=: read -r AZ_PORT_CHOICE VPN_PORT_CHOICE AZ3_PORT_CHOICE VPN3_PORT_CHOICE end <<< "$ports"
    [ "$end" = end ] || exit 2
    # При установке через bash <(curl…) stdin занят потоком скрипта, и read
    # берёт данные оттуда, а не с клавиатуры (симптом: «y» будто проигнорирован).
    # Если есть управляющий терминал и мы в интерактивном сценарии — привязываем
    # stdin к нему на весь диалог.
    if has_tty && [ "$UPDATE" = 0 ] && [ "$MIGRATE" = 0 ] \
       && [ "$REMOVE_BOT" = 0 ] && [ "$PLAN" = 0 ]; then
        exec < /dev/tty
    fi
    # План — раньше всего остального,
    # а --update и --migrate уходят своей дорогой и сделали бы настоящую
    # работу вместо отчёта о ней.
    if [ "$PLAN" = 1 ]; then
        plan_entry
        exit $?
    fi
    if layer_installed && [ -f "$FIRST_RECORD" ] && [ "$UPDATE$MIGRATE$INSTALL_BOT" != 000 ]; then
        log "Сначала завершите установку AWG в терминале командой bash install.sh."
        return 2
    fi
    if [ -f /etc/systemd/system/awg-resume.service ]; then
        log "Найден устаревший awg-resume.service. Проверьте его вручную перед установкой."
    fi
    if [ "$REMOVE_BOT" = 1 ]; then
        remove_bot_only
        exit 0
    fi
    # --bot-admins сам по себе (без --install-bot) меняет только список админов:
    # правка строки и рестарт юнита, без venv, pip и повторной раскладки бота.
    if [ "$INSTALL_BOT" = 0 ] && [ -n "$CLI_BOT_ADMINS" ] && [ -z "$CLI_BOT_TOKEN" ]; then
        set_bot_admins "$CLI_BOT_ADMINS"
        exit 0
    fi
    if [ "$UNINSTALL" = 1 ]; then
        [ -r /dev/tty ] && exec < /dev/tty
        remove_layer
        exit 0
    fi
    if [ "$INSTALL_BOT" = 1 ]; then
        install_bot_only
        exit 0
    fi
    if [ "$MIGRATE" = 1 ]; then
        migrate_layer
        exit 0
    fi
    if [ "$UPDATE" = 1 ]; then
        update_layer
        exit 0
    fi
    if [ "$INSTALL_BASE" = 1 ]; then
        install_base
        exit 0
    fi
    if ! base_installed; then
        echo
        log "AntiZapret не обнаружен (нет /root/antizapret/client.sh и up.sh)."
        log "Для установки AmneziaWG и VLESS Reality нужна работающая база AntiZapret."
        log ""
        log "Для чистого VPS начни с bash install.sh --check-base. Установи AntiZapret по docs/installation.md и проверь SSH."
        log "затем, после перезагрузки:"
        log "    bash install.sh                     # выбор AWG и VLESS Reality"
        exit 1
    fi
    log "AntiZapret обнаружен"
    if layer_installed && [ -f "$FIRST_RECORD" ]; then
        resume_first_awg
        return
    fi
    # слой уже стоит, а явных флагов нет → меню вместо молчаливой переустановки
    # (раньше повторный запуск без флагов молча генерил новую обфускацию и ломал
    # все розданные клиентам конфиги). --reconfigure/--preset — осознанный выбор,
    # они идут по старому пути без меню.
    if layer_installed && [ "$RECONFIGURE" = 0 ] && [ -z "$CLI_PRESET" ]; then
        menu_existing   # выполняет выбранное действие и завершает скрипт
    fi
    if ! layer_installed && [ ! -f "$STATE" ]; then FIRST_INSTALL=1; fi
    if [ "$SETUP_MENU" = 1 ] && [ -t 0 ] && ! layer_installed && [ ! -f "$STATE" ]; then
        install_components
        return
    fi
    log "Ставлю AmneziaWG параллельно штатным сервисам (без перезагрузки)"
    collect_choices
    awg_layer
}
main
