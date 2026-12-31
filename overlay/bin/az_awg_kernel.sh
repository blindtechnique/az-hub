#!/usr/bin/env bash
# Зависимости AWG 2.0 для установки, обновления и --component-deps.
# Пути к патчу DKMS и ожидаемую ревизию задаёт antizapret-awg-integration.sh.

# Короткая ревизия из версии пакета Launchpad. Отдельной функцией — чтобы её
# можно было прогнать на стенде: версии PPA выглядят как
# «1.0.0-0~202609140848+4569c4c~ubuntu26.04.1», и ревизия сидит между первым
# «+» и следующим «~». Форма проверена на всех сборках, которые PPA отдавал на
# 05.11.2026, включая обе ветки нумерации (amneziawg и amneziawg-linux-kmod).
# Многострочной она сделана сознательно: стенды режут функции по
# `sed -n '/^имя()/,/^}$/p'`, и однострочную такой шаблон не захватит.
kmod_pkg_rev() {  # kmod_pkg_rev <версия пакета> → короткая ревизия или ?
    local v="${1:-}" s
    case "$v" in
        *+*~*) s="${v#*+}"; s="${s%%\~*}" ;;
        *)     s="?" ;;
    esac
    printf '%s' "$s"
}

# Патч совместимости для ПАКЕТНОГО модуля. Апстрим выбирает форму вызова
# setup_udp_tunnel_sock по НОМЕРУ версии ядра, а Ubuntu внесла новую сигнатуру
# бэкпортом в 7.0.0-38 и в HWE-ядро 24.04, номер не тронув: сборка падает на
# «incompatible pointer type» — upstream issue #259. Ровно это положило боевой
# сервер: модуль не пересобрался после обновления ядра, оба юнита слоя 2.0
# ушли в failed, 62 клиента остались без связи.
#
# Правим то дерево, из которого DKMS пересобирает модуль при каждом новом
# ядре: /usr/src/amneziawg-*. Решение о форме при этом НЕ вшивается — патч
# кладёт в Kbuild способ его получить, и заголовки читаются на каждой сборке.
# Вшитый сегодня ответ после обновления ядра стал бы ложью.
#
# DKMS also patches each fresh build tree via /etc/dkms/amneziawg.conf.
# This covers replacement of /usr/src on subsequent package upgrades.
patch_kmod_src() {
    local d n=0
    [ -f "$SIGPATCH" ] || {
        err "нет $SIGPATCH — патч совместимости не наложен"
        err "На ядрах с бэкпортом сигнатуры модуль не соберётся: upstream #259."
        return 1; }
    # Глоб, а не `ls … | head -1`: под pipefail такая труба отдаёт 141, потому
    # что head выходит первым и ls получает SIGPIPE. Класс уже ловили здесь же.
    for d in /usr/src/amneziawg-*; do
        [ -d "$d" ] && [ -f "$d/compat/compat.h" ] || continue
        if python3 "$SIGPATCH" "$d"; then
            n=$((n + 1))
        else
            err "патч совместимости не лёг на $d"
            err "Скорее всего апстрим переписал блок в compat/compat.h: патч надо"
            err "привести в соответствие, а не обходить. См. upstream #259 и PR #218."
            return 1
        fi
    done
    if [ "$n" = 0 ]; then
        log "исходников модуля в /usr/src нет — патчить нечего"
    else
        log "патч совместимости наложен, деревьев: $n"
    fi
    return 0
}

# Пересборка пакетного модуля — ТОЛЬКО когда он не загружается. Если modprobe
# прошёл, трогать нечего: патч уже лежит и сработает при следующем обновлении
# ядра, а лишняя пересборка гасила бы живые интерфейсы на ровном месте.
#
# Порядок здесь проще, чем в awg3, и вот почему. Сюда попадают лишь когда
# modprobe НЕ прошёл, то есть модуля в памяти нет и интерфейсы слоя 2.0 всё
# равно не подняты — им нужен этот самый модуль. Значит гасить нечего, и
# рассинхрон «новый .ko на диске, старый в памяти», от которого awg зависает
# намертво, здесь невозможен.
rebuild_kmod() {
    local d ver="" kr; kr="$(uname -r)"
    for d in /usr/src/amneziawg-*; do
        [ -d "$d" ] || continue
        ver="${d##*/amneziawg-}"
        break
    done
    [ -n "$ver" ] || { err "в /usr/src нет исходников amneziawg — пересобирать нечем"; return 1; }
    command -v dkms >/dev/null 2>&1 || { err "нет dkms — пересобрать модуль нечем"; return 1; }
    log "пересборка модуля amneziawg/$ver под ядро $kr…"
    dkms build -m amneziawg -v "$ver" -k "$kr" || return 1
    dkms install -m amneziawg -v "$ver" -k "$kr" --force || return 1
    depmod -a || true
    modprobe amneziawg 2>/dev/null
}

kernel_flavour() {
    # Ubuntu 6.8.0-90-generic, Debian 6.12.57+deb13-cloud-amd64.
    printf '%s\n' "$1" | sed -E 's/^[^-]+-([0-9]+-)?//'
}

header_packages() {
    local os="$1" kernel="$2" flavour arch
    flavour="$(kernel_flavour "$kernel")"
    arch="$(dpkg --print-architecture)"
    { dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Depends}\n' 'linux-image-*' 2>/dev/null || true; } |
        python3 -IB "$OVERLAY/bin/az_install_checks.py" headers "$os" "$kernel" "$flavour" "$arch"
}

ensure_headers() {
    local os="$1" kernel meta packages
    kernel="$(uname -r)"
    if [ ! -f "/lib/modules/$kernel/build/Makefile" ]; then
        apt-get install -y "linux-headers-$kernel" || {
            err "Не установлены заголовки работающего ядра $kernel"
            kernel_warning=1
        }
    fi
    packages="$(header_packages "$os" "$kernel")" || packages=""
    if [ -z "$packages" ]; then
        err "Не определена линия заголовков для $kernel. Проверь DKMS до перезагрузки."
        kernel_warning=1
        return
    fi
    while read -r meta; do
        if [ "$(dpkg-query -W -f='${db:Status-Status}' "$meta" 2>/dev/null || true)" != installed ]; then
            apt-get install -y "$meta" || {
                err "Не установлен $meta. При смене ядра модуль может не собраться."
                kernel_warning=1
            }
        fi
    done <<< "$packages"
}

check_next_kernel() {
    local running image next
    running="$(uname -r)"
    for image in /boot/vmlinuz-*; do
        [ -f "$image" ] || continue
        next="${image#/boot/vmlinuz-}"
        [ "$(kernel_flavour "$next")" = "$(kernel_flavour "$running")" ] || continue
        dpkg --compare-versions "$next" gt "$running" || continue
        if [ ! -f "/lib/modules/$next/build/Makefile" ]; then
            apt-get install -y "linux-headers-$next" || err "Не установлены заголовки $next"
        fi
        if [ ! -f "/lib/modules/$next/build/Makefile" ] || ! python3 -IB "$OVERLAY/bin/az_kmod.py" --prepare "$next"; then
            err "Не перезагружай сервер в $next до проверки заголовков и сборки amneziawg (dkms status)."
            kernel_warning=1
        fi
    done
}

kernel_warning=0
audit_kernel() {
    local os_id
    os_id="$(. /etc/os-release; echo "${ID:-ubuntu}")"
    export NEEDRESTART_MODE=l
    python3 -IB "$OVERLAY/bin/az_kmod.py" --install || return 1
    ensure_headers "$os_id"
    check_next_kernel
    if [ "$kernel_warning" = 1 ]; then
        err "Перед перезагрузкой проверьте dkms status и заголовки нового ядра."
    fi
}

record_kmod_version() {
    local kpkg="" ksha=""
    local pkg
    # amneziawg is a metapackage. Its revision can belong to the tools.
    for pkg in amneziawg-dkms amneziawg-linux-kmod; do
        kpkg="$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$pkg" 2>/dev/null || true)"
        if [[ "$kpkg" == installed\ * ]]; then
            kpkg="${kpkg#installed }"
            break
        fi
        kpkg=""
    done
    ksha="$(kmod_pkg_rev "$kpkg")"
    if [ -n "$kpkg" ]; then
        log "amneziawg установлен; модуль из PPA: $kpkg (ревизия $ksha)"
        install -d -m 0755 "$SRC" 2>/dev/null || true
        printf '%s\t%s\t%s\n' "$kpkg" "$ksha" "$(uname -r)" \
            > "$AWG_KMOD_STAMP" 2>/dev/null || true
        if [ "$ksha" != "$AWG_KMOD_EXPECT" ]; then
            err "Ревизия AWG из PPA ($ksha) отличается от проверенной ($AWG_KMOD_EXPECT)."
            err "После установки проверьте dkms status и awg-doctor --deep, затем подключитесь со старым профилем."
        fi
    else
        log "amneziawg установлен (версию пакета определить не удалось)"
    fi
}

amnezia_repository() {
    local os_id="$1"
    if [ "$os_id" = "ubuntu" ]; then
        log "Подключение репозитория AmneziaWG для Ubuntu…"
        apt-get install -y software-properties-common python3-launchpadlib
        add-apt-repository -y ppa:amnezia/ppa
        apt-get update -y
    else
        # Debian и прочие не-Ubuntu: PPA недоступны. Добавляем репозиторий Amnezia
        # вручную (deb822, Suites: focal — DKMS-исходники дистро-независимы). Ключ с
        # keyserver.ubuntu.com. Метод по гайду mk16.de (проверен на Debian 13).
        log "Установка amneziawg (Debian: ручной репозиторий Amnezia + DKMS)…"
        install -d -m 0755 /usr/share/keyrings
        # ВАЖНО: на Debian 13 верификатор sqv работает от пользователя _apt и
        # не может прочитать keyring, созданный с прежним umask (600) → ошибка
        # "Permission denied (os error 13)". Пишем во временный файл и ставим 0644.
        umask 022
        curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x75C9DD72C799870E310542E24166F2C257290828" \
            | gpg --dearmor > /usr/share/keyrings/amnezia.gpg.tmp
        install -m 0644 /usr/share/keyrings/amnezia.gpg.tmp /usr/share/keyrings/amnezia.gpg
        rm -f /usr/share/keyrings/amnezia.gpg.tmp
        chmod 0644 /usr/share/keyrings/amnezia.gpg
        cat > /etc/apt/sources.list.d/amnezia.sources <<'EOF'
Types: deb
URIs: https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu
Suites: focal
Components: main
Signed-By: /usr/share/keyrings/amnezia.gpg
EOF
        apt-get update -y
    fi
}

# Userspace only. Do not fall back to the kernel metapackage on a clean host.
install_awg_tools_only() {
    if command -v awg >/dev/null && command -v awg-quick >/dev/null; then return; fi
    if ! apt-cache show amneziawg-tools >/dev/null 2>&1; then
        apt-get update -y
        apt-get install -y --no-install-recommends ca-certificates curl gnupg2
        amnezia_repository "$(. /etc/os-release; echo "$ID")"
    fi
    apt-get install --no-upgrade --no-remove --no-install-recommends -y amneziawg-tools
}

install_awg() {
    python3 "$SIGPATCH" --install-dkms || return 1
    if command -v awg >/dev/null 2>&1 && modinfo amneziawg >/dev/null 2>&1; then
        log "amneziawg уже установлен"; record_kmod_version; return
    fi
    export DEBIAN_FRONTEND=noninteractive
    local os_id="ubuntu"
    [ -r /etc/os-release ] && os_id="$(. /etc/os-release; echo "${ID:-ubuntu}")"
    apt-get update -y
    apt-get install -y ca-certificates curl gnupg2 dkms build-essential \
        python3-venv || true
    # kernel headers: имена различаются (Debian cloud vs обычные ядра)
    ensure_headers "$os_id"

    amnezia_repository "$os_id"
    if [ "$os_id" = "ubuntu" ]; then
        apt-get install -y amneziawg
    else
        apt-get install -y amneziawg amneziawg-tools
    fi

    # Патч накладываем ДО проверки загрузки и независимо от её исхода: он нужен
    # не сегодняшней сборке, а завтрашней — той, которую DKMS сделает сам после
    # обновления ядра. Отказ патча НЕ валит установку: модуль может работать
    # уже сейчас, и ломать рабочую интеграцию из-за будущей беды неправильно.
    # Но и молчать нельзя — последствие названо вслух.
    patch_kmod_src || err "патч не наложен: следующее обновление ядра может положить слой 2.0"

    if command -v awg >/dev/null 2>&1 && modprobe amneziawg 2>/dev/null; then
        record_kmod_version
    else
        # Модуль не загрузился — но дерево уже пропатчено, и самая частая
        # причина отказа на сегодня это ровно та сигнатура (upstream #259,
        # Ubuntu 7.0.0-38 и HWE-24.04). Поэтому одна попытка пересборки, и
        # только теперь: до патча она повторила бы тот же отказ.
        if rebuild_kmod; then
            record_kmod_version
            log "модуль amneziawg собран и загружен после патча совместимости"
        else
            err "Модуль amneziawg не загрузился, и пересборка не помогла."
            err "На свежих ядрах Debian сборка DKMS может падать (upstream #143);"
            err "на ядрах Ubuntu с бэкпортом сигнатуры setup_udp_tunnel_sock —"
            err "см. upstream #259. Проверь:"
            err "    dkms status ; cat /var/lib/dkms/amneziawg/*/build/make.log"
            err "Рекомендуемая платформа — Ubuntu 24.04 (протестирована)."
        fi
    fi
}
