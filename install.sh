#!/usr/bin/env bash
# install.sh — установка AZ-Hub с AmneziaWG 2.0 и 3.1, Telegram-ботом и VLESS Reality.
#
# Выполняйте команды от root из полной копии выбранной ветки проекта.
# На чистом VPS сначала bash install.sh --check-base, установите AntiZapret, проверьте SSH
# после перезагрузки. Если AntiZapret уже работает, пропустите этот шаг.
# bash install.sh позволяет выбрать AWG 2.0, AWG 3.1 и VLESS Reality
#   --menu                      консоль AZ Hub
#   --role single|controller|node|relay   обычный VPS, управление, VPN или nginx-stream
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
#   --vless --host ДОМЕН --disconnect [--plan]  первая установка с адресным отключением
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
#   --check-awg ФАЙЛ [--json]   локальная проверка клиентского .conf, без установки
#   --awg-only 2|3.1|both       отдельный AWG поверх AntiZapret, без служб AZ Hub
#   --awg-only update|remove|restore   управление отдельной установкой, доступен --plan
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

# Never hand a standalone request to a full installer, including mixed options.
for option in "$@"; do
    if [[ "$option" == --role && ( "$1" != --role || $# -gt 2 || ( $# == 2 && ! "${2:-}" =~ ^(single|controller|node|relay)$ ) ) ]]; then
        echo "Запустите --role отдельно с одним из значений single, controller, node или relay." >&2
        exit 2
    fi
    if [[ "$option" == --check-awg && "$1" != --check-awg ]]; then
        echo "Используйте --check-awg первой опцией" >&2
        exit 2
    fi
    if [[ "$option" == --awg-only && "$1" != --awg-only ]]; then
        echo "Используйте --awg-only первой опцией" >&2
        exit 2
    fi
done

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
    --check-awg)
        shift
        exec python3 -IB "$(dirname "${BASH_SOURCE[0]}")/overlay/bin/az_awg_import.py" "$@"
        ;;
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
SERVER_ROLE=single
if [[ ${1:-} == --role ]]; then
    if [[ $# == 1 ]]; then
        [[ -t 0 ]] || { echo "Укажите роль single, controller, node или relay." >&2; exit 2; }
        echo "  1. Обычный сервер · VPN и бот на одном VPS"
        echo "  2. Управляющий сервер · один бот для нескольких VPS, без VPN"
        echo "  3. Подключаемый сервер · VPN без второго бота"
        echo "  4. Ретранслятор · отдельный nginx-stream без VPN и бота"
        read -r -p "Выберите роль [1] › " role_choice
        case ${role_choice:-1} in
            1) set -- --role single ;;
            2) set -- --role controller ;;
            3) set -- --role node ;;
            4) set -- --role relay ;;
            *) echo "Установка отменена."; exit 2 ;;
        esac
    fi
    SERVER_ROLE=$2
    shift 2
    if [[ "$SERVER_ROLE" == relay ]]; then
        exec python3 -IB "$REPO_DIR/overlay/bin/az_relay_agent.py" --install
    elif [[ -e /var/lib/az-hub-relay/server-id ]]; then
        echo "Здесь уже установлен ретранслятор. Используйте az-hub --status." >&2
        exit 2
    elif [[ "$SERVER_ROLE" == controller ]]; then
        exec python3 -IB "$REPO_DIR/overlay/bin/az_controller_install.py" "$REPO_BRANCH"
    elif [[ "$SERVER_ROLE" == node ]]; then
        if [[ -e /etc/systemd/system/awg-bot.service || -e "$DATA_DIR/bot.env" || -e /var/lib/az-hub/controller-only ]]; then
            echo "На этом сервере уже есть бот. Его настройки сохранены. Для подключения откройте az-hub --nodes." >&2
            exit 2
        fi
        NO_BOT=1
        export AZ_HUB_NODE_INSTALL=1
        echo "Подключаемый сервер · VPN без второго бота. После установки выполните команду из раздела «Серверы»."
    fi
fi
if [[ -e /var/lib/az-hub-relay/server-id ]]; then
    echo "На этом VPS установлен отдельный ретранслятор. Используйте az-hub --status." >&2
    exit 2
fi
if [[ -e /var/lib/az-hub/controller-only && $# == 0 ]]; then
    exec /usr/local/bin/az-hub --nodes
fi
if [[ ${1:-} == --awg-only ]]; then
    shift
    exec python3 -IB "$REPO_DIR/vless/awg_only.py" "$@"
fi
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
err() { printf '[install] %s\n' "$*" >&2; }

base_installed() {
    # надёжный признак установленного AntiZapret — его ключевые файлы
    # (не зависим от формата вывода systemctl, который подводил на свежих серверах)
    [ -f /root/antizapret/client.sh ] || [ -f /root/antizapret/up.sh ]
}

layer_installed() { [ -f /etc/amnezia/amneziawg/services.env ]; }

# зарезервировано ванилью: WG 51443/51080, «-am» редирект 52443/52080, резерв WG
# 540/580, резерв OpenVPN 80/443/504/508, реальный OpenVPN 50080/50443, 1194, 53, 22
RESERVED_PORTS="22 53 80 443 504 508 540 580 1194 50080 50443 51080 51443 52080 52443"

# Загружаем только после bootstrap и разбора флагов. Функции выполняются
# в том же shell, чтобы сохранить состояние мастера, блокировки и ловушки.
for module in base wizard services awg menu; do
    path="$REPO_DIR/overlay/bin/az_install_${module}.sh"
    if [[ ! -f "$path" || ! -s "$path" || ! -r "$path" || -L "$path" ]]; then
        echo "[install] Не удалось загрузить модуль установщика: $path" >&2
        exit 1
    fi
done
unset module path
# shellcheck source=overlay/bin/az_install_base.sh
source "$REPO_DIR/overlay/bin/az_install_base.sh"
# shellcheck source=overlay/bin/az_install_wizard.sh
source "$REPO_DIR/overlay/bin/az_install_wizard.sh"
# shellcheck source=overlay/bin/az_install_services.sh
source "$REPO_DIR/overlay/bin/az_install_services.sh"
# shellcheck source=overlay/bin/az_install_awg.sh
source "$REPO_DIR/overlay/bin/az_install_awg.sh"
# shellcheck source=overlay/bin/az_install_menu.sh
source "$REPO_DIR/overlay/bin/az_install_menu.sh"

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
        if [[ "$SERVER_ROLE" == node ]]; then
            log "    bash install.sh --role node         # VPN без второго бота"
        else
            log "    bash install.sh                     # выбор AWG и VLESS Reality"
        fi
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
