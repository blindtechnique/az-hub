#!/usr/bin/env bash
# Создание конфигов и запуск интерфейсов по плану antizapret-awg-integration.sh.
# Обе версии сохраняют существующие ключи и список пиров.

# ── AWG 2.0 ──────────────────────────────────────────────────────────────────
build_iface() {
    local name="$1" subnet="$2" port="$3" src_wg="$4"
    local conf="$AWG_DIR/${name}.conf" priv=""
    # извлечение ключа через cut (сохраняет хвостовой '=' base64) + валидация
    # `|| true` обязателен: код функции — это код конвейера, а grep без
    # совпадения отдаёт 1. Присваивания ниже — простые, в теле if, поэтому
    # маскировки нет: build_iface умирал молча, и заготовленные ветки
    # «ключ отсутствует или битый» были недостижимы именно тогда, когда нужны
    # (конфиг перезаписывается усекающим редиректом — прерывание в этом окне
    # оставляет файл без строки PrivateKey). Пустую строку отбракует _valid_key.
    _extract_key() { grep '^PrivateKey' "$1" 2>/dev/null | head -1 | cut -d= -f2- | tr -d ' \t' || true; }
    _valid_key()   { [ -n "$1" ] && awg pubkey >/dev/null 2>&1 <<< "$1"; }

    if [ -f "$conf" ]; then priv="$(_extract_key "$conf")"; fi
    if ! _valid_key "$priv" && [ -f "$src_wg" ]; then priv="$(_extract_key "$src_wg")"; fi
    if _valid_key "$priv"; then
        log "Интерфейс $name: ключ сервера валиден, сохраняю"
    else
        if ! priv="$(awg genkey)" || ! _valid_key "$priv"; then
            err "Не удалось получить ключ для $name. Конфигурация сохранена без изменений."
            return 1
        fi
        log "Интерфейс $name: сгенерирован новый ключ (старый отсутствовал/битый)"
    fi
    # сохраняем существующие [Peer]-блоки
    local peers=""
    [ -f "$conf" ] && peers="$(awk '/^\[Peer\]/{p=1} p{print}' "$conf")"
    {
        echo "# AntiZapret-AWG server interface $name"
        echo "[Interface]"
        echo "PrivateKey = $priv"
        echo "Address = ${subnet}.1/24"
        echo "ListenPort = $port"
        echo "MTU = $MTU"
        echo "__AWG_OBFUSCATION__"
        if [ -n "$peers" ]; then echo; echo "$peers"; fi
    } > "$conf.new"
    # Через временный файл и mv, а не усекающим редиректом: единственная копия
    # списка пиров на время записи живёт в переменной, и обрыв в этом окне
    # оставлял конфиг без единого [Peer]. Ключ сервера при этом перевыпускается
    # вслух, у пиров такой ветки нет — они исчезали молча, а живое ядро
    # переставало быть копией на ближайшем же перезапуске интерфейса.
    # mv в пределах каталога атомарен: конфиг либо прежний, либо новый.
    chmod 600 "$conf.new"
    mv -f "$conf.new" "$conf"
}

build_interfaces() {
    # ключ сервера наследуем от ванильного WG только как fallback при первой
    # установке — иначе ключ берётся из нашего же существующего конфига
    build_iface "$AZ_IFACE"  "$AZ_SUBNET"  "$AZ_PORT"  "$WG_DIR/antizapret.conf"
    build_iface "$VPN_IFACE" "$VPN_SUBNET" "$VPN_PORT" "$WG_DIR/vpn.conf"
}

switch_services() {
    systemctl enable "awg-quick@${AZ_IFACE}" "awg-quick@${VPN_IFACE}"
    # Надёжный (пере)запуск: stop сбрасывает состояние сервиса и делает down,
    # ip link del принудительно убирает «зависший» интерфейс (иначе awg-quick up
    # падает с «already exists»), затем чистый start.
    for i in "$AZ_IFACE" "$VPN_IFACE"; do
        systemctl stop "awg-quick@$i" 2>/dev/null || true
        ip link del "$i" 2>/dev/null || true
    done
    systemctl start "awg-quick@${AZ_IFACE}" "awg-quick@${VPN_IFACE}" || {
        err "awg-quick не стартовал — проверь modprobe amneziawg (возможен reboot) и логи"
        return 1
    }
    # gen_obfuscation may return 3 before the first start. Do not turn that
    # provisional state into success or publish clients without verification.
    for i in "$AZ_IFACE" "$VPN_IFACE"; do
        python3 "$DEST/awg2-verify-profile.py" \
            "$AWG_DIR/obfuscation.env" "$AWG_DIR/$i.conf" "$i" || return 1
    done
    systemctl restart antizapret 2>/dev/null || true
    log "awg-quick@${AZ_IFACE} и awg-quick@${VPN_IFACE} перезапущены (чистый старт)"
    # DNS: view в kresd.conf для наших подсетей (идемпотентно)
    # Без глушилки: шаг, который умеет тихо не сработать, и вызов, который это
    # проглатывает, — так пропажа DNS-view и прожила незамеченной.
    "$DEST/awg-knot-view.sh" || err "DNS: view для подсетей слоя не добавлены (см. вывод выше)"
}

# ── AWG 3.x ──────────────────────────────────────────────────────────────────
# Ключ сервера наследуется из своего же конфига, как и у слоя 2.0, — чтобы
# переустановка не выбивала уже розданных клиентов.
build_iface3() {
    local name="$1" subnet="$2" port="$3"
    local conf="$AWG_DIR/${name}.conf" priv="" peers=""
    # `|| true` обязателен: код функции — это код конвейера, а grep без
    # совпадения отдаёт 1. Присваивания ниже — простые, в теле if, поэтому
    # маскировки нет: build_iface умирал молча, и заготовленные ветки
    # «ключ отсутствует или битый» были недостижимы именно тогда, когда нужны
    # (конфиг перезаписывается усекающим редиректом — прерывание в этом окне
    # оставляет файл без строки PrivateKey). Пустую строку отбракует _valid_key.
    _extract_key3() { grep '^PrivateKey' "$1" 2>/dev/null | head -1 | cut -d= -f2- | tr -d ' \t' || true; }
    _valid_key3()   { [ -n "$1" ] && awg pubkey >/dev/null 2>&1 <<< "$1"; }
    if [ -f "$conf" ]; then
        priv="$(_extract_key3 "$conf")"
        peers="$(awk '/^\[Peer\]/{p=1} p{print}' "$conf")"
    fi
    if _valid_key3 "$priv"; then
        log "Интерфейс $name: ключ сервера сохранён"
    else
        if ! priv="$(awg genkey)" || ! _valid_key3 "$priv"; then
            err "Не удалось получить ключ для $name. Конфигурация сохранена без изменений."
            return 1
        fi
        log "Интерфейс $name: сгенерирован новый ключ"
    fi
    umask 077
    {
        echo "# AntiZapret-AWG — серверный интерфейс $name (слой 3.0)"
        echo "# Параметры 3.0 лежат отдельно в ${name}.v3: awg setconf их не понимает."
        echo "[Interface]"
        echo "PrivateKey = $priv"
        echo "Address = ${subnet}.1/24"
        echo "ListenPort = $port"
        echo "MTU = $MTU3"
        echo "__AWG3_OBFUSCATION__"
        [ -n "$peers" ] && { echo; printf '%s\n' "$peers"; }
    } > "$conf.new"
    # Через временный файл и mv, а не усекающим редиректом: единственная копия
    # списка пиров на время записи живёт в переменной, и обрыв в этом окне
    # оставлял конфиг без единого [Peer]. Ключ сервера при этом перевыпускается
    # вслух, у пиров такой ветки нет — они исчезали молча, а живое ядро
    # переставало быть копией на ближайшем же перезапуске интерфейса.
    # mv в пределах каталога атомарен: конфиг либо прежний, либо новый.
    chmod 600 "$conf.new"
    mv -f "$conf.new" "$conf"
    # параметры интерфейса для датапаса. NAT=0: за него отвечает AntiZapret,
    # свой MASQUERADE дал бы двойной NAT
    {
        echo "SUBNET=${subnet}.0/24"
        echo "PORT=$port"
        echo "NAT=0"
        echo "DNS=$SERVER_DNS"
    } > "$AWG_DIR/${name}.env"
    chmod 600 "$AWG_DIR/${name}.env"
}

build_interfaces3() {
    build_iface3 "$AZ3_IFACE"  "$AZ3_SUBNET"  "$AZ3_PORT"
    build_iface3 "$VPN3_IFACE" "$VPN3_SUBNET" "$VPN3_PORT"
}

switch_services3() {
    cp "$OVERLAY/systemd/awg3@.service" /etc/systemd/system/awg3@.service
    systemctl daemon-reload
    systemctl enable "awg3@${AZ3_IFACE}" "awg3@${VPN3_IFACE}" >/dev/null 2>&1 || true
    local i
    for i in "$AZ3_IFACE" "$VPN3_IFACE"; do
        systemctl stop "awg3@$i" 2>/dev/null || true
        ip link del "$i" 2>/dev/null || true
    done
    local failed=0
    for i in "$AZ3_IFACE" "$VPN3_IFACE"; do
        systemctl start "awg3@$i" 2>/dev/null && continue
        failed=1
        err "слой 3.0: awg3@$i не стартовал. Последние строки журнала:"
        journalctl -u "awg3@$i" -n 12 --no-pager 2>/dev/null | sed 's/^/    /' >&2
    done
    # Раньше здесь при любом исходе печаталось «Слой 3.0 поднят» — прямо после
    # сообщения об ошибке. Теперь итог соответствует тому, что произошло.
    if finish_engine "$failed" "$AZ3_IFACE" "$VPN3_IFACE"; then
        log "Слой 3.x поднят: $AZ3_IFACE (порт $AZ3_PORT), $VPN3_IFACE (порт $VPN3_PORT)"
    else
        err "слой 3.0 не поднялся; слой 2.0 и ваниль не затронуты. Диагностика: awg-doctor"
        return 1
    fi
}
