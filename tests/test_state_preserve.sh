#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# «Не спрашивали — не меняем»: ответы владельца переживают --preset.
#
# collect_choices задаёт локальные умолчания (TEMPLATE='', FP=chrome, MTU=1320,
# HOST='', PRESET3='') и только потом ветвится. ВСЕ диалоги — обфускация,
# мимикрия, браузер, MTU, домен — лежат в ветке else, а --preset уходит в ветку
# if, то есть не спрашивается ничего. Дальше state перезаписывается целиком, и
# в него уезжали именно умолчания, поверх выбранного владельцем.
#
# Цена ошибки: сервер с мимикрией web, браузером safari, MTU 1280 и отдельным
# пресетом слоя 3.0 после одной команды `install.sh --preset paranoid`
# оказывался на авто/chrome/1320, а слой 3.0 переезжал на пресет слоя 2.0 —
# пустой PRESET3 значит «как у 2.0». Вернуть было неоткуда: и install-state.env,
# и obfuscation.meta уже перезаписаны, а флагов --mtu и --host у install.sh нет.
#
# Первая попытка этой починки перенесла только MTU и HOST и оставила соседние
# ключи затираться, а тест этого не увидел, потому что стенд ВСЕГДА задавал
# CLI_TEMPLATE и CLI_FP. Отсюда раздел 2: он гоняет ту же функцию с пустым CLI.
#
# Обратная сторона правила проверяется разделом 6: --reconfigure по-прежнему
# спрашивает и по-прежнему МЕНЯЕТ. Починка «заморозить сохранённое» сломала бы
# именно это.
#
#   bash tests/test_state_preserve.sh

fail=0
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
cd "$ROOT" || exit 1

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ok()  { printf '  ✔ %s\n' "$1"; }
bad() { printf '  ✘ %s\n' "$1"; [ $# -gt 1 ] && printf '     %s\n' "$2"; fail=1; }
head_() { printf '\n\033[1m%s\033[0m\n' "$1"; }

# Run the real collector and Python planner, redirect only the host probes.
CC="$(sed -n '/^install_plan()/,/^}$/p;/^pending_choices()/,/^}$/p;/^collect_choices()/,/^}$/p;/^publish_choices()/,/^}$/p' overlay/bin/az_install_wizard.sh)"
CC="${CC//\/run\/az-hub-install./$WORK/az-hub-install.}"
[ -n "$CC" ] || exit 1

# ── стенд ───────────────────────────────────────────────────────────────────
# Функция вырезается из install.sh и запускается с заглушками вместо диалогов:
# нас интересует ровно то, что она положит в state. T_CLI и F_CLI — то, что
# владелец задал в командной строке; пустые значения означают «не задавал».
T_CLI=tls
F_CLI=firefox
P3_CLI=""
T3_CLI=""
# Версия слоя. VER_CLI="" означает «--awg не задан», и тогда всё решает либо
# сохранённое значение, либо диалог.
VER_CLI=both
PORTS_CLI=""
run_cc() {  # run_cc <строки прежнего state или ""> <CLI_PRESET> <RECONFIGURE> [ответы диалога]
    local prev="$1" preset="$2" rec="$3" answers="${4:-}"
    local st="$WORK/install-state.env" logf="$WORK/run.log"
    rm -f "$st"
    [ -n "$prev" ] && printf '%s\n' "$prev" > "$st"
    # shellcheck disable=SC2034  # их читает вырезанная функция через eval
    (
        set -euo pipefail
        CLI_TRAILERS="" CLI_COOKIES="" CLI_MTU3="" RESERVED_PORTS=""
        REPO_DIR="$PWD"
        DATA_DIR="$WORK"
        STATE="$st"
        RECONFIGURE="$rec"
        NO_BOT=1                       # бот в этом тесте не участвует
        CLI_PORTS="$PORTS_CLI" CLI_PORTS3=""
        CLI_PRESET="$preset" CLI_TEMPLATE="$T_CLI" CLI_FP="$F_CLI"
        CLI_PRESET3="$P3_CLI" CLI_TEMPLATE3="$T3_CLI" CLI_AWG_VER="$VER_CLI"
        log() { printf 'LOG %s
' "$*"; }
        layer_installed() { test -f "$WORK/services.env"; }
        installer_ui() { return 1; }
        eval "$CC"
        collect_choices || exit 2
        publish_choices || exit 2
        printf 'ПОРТ_ВЫБОР=%s\n' "${AZ_PORT_CHOICE:-}"
    ) <<< "$answers"$'\n\n\n\n' > "$logf" 2>&1 || {
        printf 'ПАДЕНИЕ\n'
        sed 's/^/       /' "$logf" >&2
        return 1
    }
    cat "$st"
}

val() {  # val <текст state> <ключ> → значение без кавычек
    printf '%s\n' "$1" | sed -n "s/^$2='\(.*\)'\$/\1/p"
}

want() {  # want <текст state> <ключ> <ожидание> <чем это кончится>
    local got; got="$(val "$1" "$2")"
    if [ "$got" = "$3" ]; then
        ok "$2 = «$3»"
    else
        bad "$2 стало «$got», ждали «$3»" "$4"
    fi
}

# Сервер, на котором владелец в своё время ответил на все вопросы.
PREV="AWG_PRESET='medium'
AWG_TEMPLATE='web'
AWG_PRESET3='medium'
AWG_TEMPLATE3='quic'
AWG_FP='safari'
AWG_BOT_INSTALL='0'
AWG_BOT_TOKEN=''
AWG_BOT_ADMINS=''
AWG_MTU='1280'
AWG_HOST='yandex.ru'
AWG_VER='both'"

# ═══════════════════════════════════════════════════════════════════════════
head_ "1. --preset с явными флагами: заданное применяется"
T_CLI=tls F_CLI=firefox P3_CLI=high T3_CLI=dns
S="$(run_cc "$PREV" paranoid 0)"
want "$S" AWG_PRESET    paranoid "пресет из CLI не применён — команда ничего не сделала"
want "$S" AWG_TEMPLATE  tls      "шаблон из CLI не применён"
want "$S" AWG_FP        firefox  "профиль браузера из CLI не применён"
want "$S" AWG_PRESET3   high     "пресет слоя 3.0 из CLI не применён"
want "$S" AWG_TEMPLATE3 dns      "шаблон слоя 3.0 из CLI не применён"

# ═══════════════════════════════════════════════════════════════════════════
head_ "2. --preset без остальных флагов: не тронуто НИЧЕГО из неспрошенного"
# Ровно этот случай пропустила первая попытка починки: перенесли MTU и HOST,
# а мимикрию, браузер и профиль слоя 3.0 оставили затираться умолчаниями.
T_CLI="" F_CLI="" P3_CLI="" T3_CLI=""
S="$(run_cc "$PREV" paranoid 0)"
want "$S" AWG_PRESET    paranoid "ради этого команду и звали"
want "$S" AWG_TEMPLATE  web       "мимикрия ушла в авто — сервер сменил маскировку молча"
want "$S" AWG_FP        safari    "браузерный профиль сброшен в chrome"
want "$S" AWG_PRESET3   medium    "слой 3.0 переехал на пресет слоя 2.0"
want "$S" AWG_TEMPLATE3 quic      "мимикрия слоя 3.0 сброшена"
want "$S" AWG_MTU       1280      "MTU сброшен в 1320 — клиентам с узким каналом станет хуже"
want "$S" AWG_HOST      yandex.ru "домен мимикрии потерян"

# ═══════════════════════════════════════════════════════════════════════════
head_ "3. Чистая установка с --preset берёт умолчания"
# Переносить нечего — здесь умолчания правильны, и правка не должна была
# превратить отсутствие state в отказ или в пустые значения.
T_CLI="" F_CLI="" P3_CLI="" T3_CLI=""
S2="$(run_cc "" high 0)"
want "$S2" AWG_MTU      1320   "умолчание MTU потеряно"
want "$S2" AWG_FP       chrome "умолчание профиля браузера потеряно"
want "$S2" AWG_HOST     ""     "домен взялся ниоткуда"
want "$S2" AWG_TEMPLATE ""     "шаблон взялся ниоткуда"

# ═══════════════════════════════════════════════════════════════════════════
head_ "4. Пустые значения в state не выдаются за ответы"
# Старый state (до появления этих ключей) или ручная правка: переносить нечего,
# значит работает умолчание, а не пустой MTU в конфиге сервера.
T_CLI="" F_CLI="" P3_CLI="" T3_CLI=""
S3="$(run_cc "AWG_PRESET='low'
AWG_MTU=''
AWG_FP=''
AWG_HOST=''
AWG_VER='both'" low 0)"
want "$S3" AWG_MTU 1320   "пустой MTU просочился в конфиг"
want "$S3" AWG_FP  chrome "пустой профиль браузера просочился"

# ═══════════════════════════════════════════════════════════════════════════
head_ "5. Явный флаг сильнее сохранённого"
# Обратная сторона: перенос не должен превращаться в «заморозить навсегда».
T_CLI=voip F_CLI=chrome P3_CLI="" T3_CLI=""
S5="$(run_cc "$PREV" low 0)"
want "$S5" AWG_TEMPLATE voip   "флаг --template проигнорирован"
want "$S5" AWG_FP       chrome "флаг --fp проигнорирован"
want "$S5" AWG_PRESET3  medium "а неспрошенное всё равно перенесено"

# ═══════════════════════════════════════════════════════════════════════════
head_ "6. --reconfigure по-прежнему спрашивает и по-прежнему меняет"
# Ответы диалога: пресет 5 (paranoid), пресет3 3, мимикрия 0 (авто),
# браузер 1 (chrome), MTU 3 (1280), домен 2 + свой.
T_CLI="" F_CLI="" P3_CLI="" T3_CLI=""
S4="$(run_cc "$PREV" "" 1 "5
3
0
1
3
2
example.org")"
want "$S4" AWG_MTU    1280        "диалог MTU не отработал"
want "$S4" AWG_HOST   example.org "диалог домена не отработал"
want "$S4" AWG_PRESET paranoid    "диалог пресета не отработал"
want "$S4" AWG_FP     chrome      "диалог браузера не отработал"

# ═══════════════════════════════════════════════════════════════════════════
head_ "8. --preset не переспрашивает версию слоя"
# Самое дорогое из неспрошенного. Умолчанием диалога было «обе сразу», то есть
# Enter на сервере, поставленном как 2.0-only, доставлял весь слой 3.0: сборку
# Go и amneziawg-go, два новых интерфейса, две подсети, два порта. И вторая
# половина: --plan выходит ДО collect_choices и читает AWG_VER из state, а
# прогон переспрашивал — `--plan --preset X` показывал одни слои, а
# `--preset X` делал другие. Сухой прогон врал.
T_CLI="" F_CLI="" P3_CLI="" T3_CLI="" VER_CLI=""
S6="$(run_cc "AWG_PRESET='medium'
AWG_MTU='1280'
AWG_VER='2'" paranoid 0)"
want "$S6" AWG_VER 2 "сервер 2.0-only получит слой 3.0, которого не заказывал"
case "$(cat "$WORK/run.log")" in
    *"Какую версию AmneziaWG"*) bad "--preset спрашивает про версию слоя" \
        "он не спрашивал ни MTU, ни домен — значит и версию менять не должен" ;;
    *) ok "и вопроса не задаёт вовсе" ;;
esac

# ═══════════════════════════════════════════════════════════════════════════
head_ "9. Там, где версию спрашивают, умолчание — то, что уже стоит"
# Пункт меню «Переустановить заново» обещает переспросить ВСЕ параметры, и это
# обещание остаётся. Но Enter обязан означать «как есть», а не «добавь слой».
T_CLI="" F_CLI="" P3_CLI="" T3_CLI="" VER_CLI=""
S7="$(run_cc "AWG_PRESET='medium'
AWG_VER='2'" "" 1 "
3
0
1
1
1")"
grep -q 'Какую версию AmneziaWG' "$WORK/run.log" || bad "Пропущен выбор версии"
want "$S7" AWG_VER 2 "Enter изменил версию слоя"

# ═══════════════════════════════════════════════════════════════════════════
head_ "10. На чистой установке умолчание прежнее — «обе сразу»"
# Переносить нечего, и здесь «обе сразу» правильно: это и есть рекомендуемый
# вариант для нового сервера.
T_CLI="" F_CLI="" P3_CLI="" T3_CLI="" VER_CLI=""
S8="$(run_cc "" "" 0 "
3
3
0
1
1
1")"
grep -q 'Какую версию AmneziaWG' "$WORK/run.log" || bad "Пропущен выбор версии"
want "$S8" AWG_VER both "новый сервер должен получать оба слоя по умолчанию"

# ═══════════════════════════════════════════════════════════════════════════
head_ "11. --awg-ports не перебивает закреплённый порт молча"
# Разбор флага стоял ВЫШЕ раннего возврата, а AZ_PORT_CHOICE объявлена без
# local: значение переживало return и уезжало вниз как --az-port, перебивая
# закрепление вопреки комментарию рядом. Сервер начинал слушать другой порт, а
# Endpoint у ВСЕХ выданных конфигов оставался прежним — regen-all его не правит,
# лечится только перевыпуском. Вдобавок --plan выходит до collect_choices и
# печатал СТАРЫЕ порты: сухой прогон и настоящий расходились.
T_CLI="" F_CLI="" P3_CLI="" T3_CLI="" VER_CLI=both
PORTS_CLI="30000,30001"
S9="$(run_cc "$PREV" "" 0)"
LOG="$(cat "$WORK/run.log")"
case "$LOG" in
    *"ПОРТ_ВЫБОР=30000"*) bad "флаг разобран на установленном сервере" \
        "порт переедет, а Endpoint у выданных конфигов останется старым" ;;
    *) ok "флаг не применён" ;;
esac
case "$LOG" in
    *"ПОРТ_ВЫБОР="[0-9]*) bad "выбор порта уехал вниз" "$(printf '%s' "$LOG" | grep ПОРТ_ВЫБОР)" ;;
    *) ok "и вниз ничего не уехало" ;;
esac
case "$LOG" in
    *"не применены"*) ok "и сказано вслух, а не проигнорировано молча" ;;
    *) bad "флаг проигнорирован молча" "владелец решит, что порт сменился" ;;
esac
[ -n "$S9" ] && ok "прогон при этом не упал" || bad "collect_choices упала" "$LOG"

# Обратная сторона: с --reconfigure смена порта — осознанное действие, и она
# обязана работать. Иначе починка превратилась бы в «порт сменить нельзя».
T_CLI="" F_CLI="" P3_CLI="" T3_CLI="" VER_CLI=both
PORTS_CLI="30000,30001"
run_cc "$PREV" "" 1 "5
3
0
1
3
1" >/dev/null
case "$(cat "$WORK/run.log")" in
    *"ПОРТ_ВЫБОР=30000"*) ok "с --reconfigure флаг применяется" ;;
    *) bad "--reconfigure --awg-ports не работает" "сменить порт стало нечем" ;;
esac
touch "$WORK/services.env"
if run_cc "$PREV" "" 1 "" >/dev/null 2>&1 || ! grep -q 'install.sh --ports' "$WORK/run.log"; then
    bad "Не защищены порты действующей установки" ""
fi
PORTS_CLI=""

# ═══════════════════════════════════════════════════════════════════════════
head_ "7. Второй набор ответов тоже переносится без переопределений"
ALT="AWG_VER=3
AWG_TEMPLATE=dns
AWG_FP=firefox
AWG_PRESET3=high
AWG_TEMPLATE3=tls
AWG_MTU=1337
AWG_HOST=alt.example"
VER_CLI=""
S10="$(run_cc "$ALT" high 0)"
while IFS='=' read -r k v; do
    want "$S10" "$k" "$v" "не перенесено $k"
done <<< "$ALT"

printf '\n'
[ "$fail" = 0 ] && echo "═══ ВСЁ ЗЕЛЁНОЕ ═══" || echo "═══ ЕСТЬ ПАДЕНИЯ ═══"
exit "$fail"
