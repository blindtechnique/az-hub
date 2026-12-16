#!/bin/bash
# Приёмка раздельных пресетов и портов для слоёв 2.0 и 3.0.
INST="${1:?install.sh}"; INTG="${2:?integration.sh}"
fail=0
chk() { if [ "$2" = "$3" ]; then echo "  ✔ $1"; else echo "  ✘ $1 — ждали [$3], получили [$2]"; fail=1; fi; }
has() { if grep -qF -- "$2" "$3"; then echo "  ✔ $1"; else echo "  ✘ $1"; fail=1; fi; }

echo "── Флаги появились ─────────────────────────────────────────────────────"
has "install.sh знает --preset3"     '--preset3) CLI_PRESET3='   "$INST"
has "install.sh знает --template3"   '--template3) CLI_TEMPLATE3=' "$INST"
has "install.sh знает --awg3-ports"  '--awg3-ports) CLI_PORTS3='  "$INST"
has "integration знает --preset3"    '--preset3) PRESET3='        "$INTG"
has "integration знает --az3-port"   '--az3-port) CLI_AZ3_PORT='  "$INTG"
has "флаги описаны в справке"        '--awg3-ports A,V'           "$INST"

echo
echo "── Обратная совместимость: пусто = как у слоя 2.0 ──────────────────────"
has "integration подставляет PRESET"  'local p3="${PRESET3:-$PRESET}"' "$INTG"
has "и TEMPLATE"                      't3="${TEMPLATE3:-$TEMPLATE}"'   "$INTG"
planner="$(dirname "$INST")/overlay/bin/az_install_plan.py"
layer="$(python3 -EBs "$planner" layer /dev/null "" "" "" "" "" "")" || fail=1
chk "пустой пресет второго слоя" "$(sed -n '4p' <<< "$layer")" ""
has "переменные объявлены под set -u" 'PRESET3=""; TEMPLATE3=""'       "$INTG"

echo
echo "── Приоритет портов: CLI > закреплённый > случайный ────────────────────"
has "AZ3_PORT"  'AZ3_PORT="${CLI_AZ3_PORT:-${pinned_az3:-'   "$INTG"
has "VPN3_PORT" 'VPN3_PORT="${CLI_VPN3_PORT:-${pinned_vpn3:-' "$INTG"

echo
echo "── Предупреждение про router и low ─────────────────────────────────────"
has "названы прямо"        'router и low — БЕЗ header protection' "$planner"
has "сказано, с чего начинается полный 3.1" 'полного набора функций 3.1 выберите medium' "$planner"
has "подтверждение после выбора"            'слой 3.1 будет без header protection' "$planner"

echo
echo "── Вопросы только для выбранных слоёв без заданных портов ───────────────"
for ver in 2 3; do
    pair=""; pair3=""
    if [ "$ver" = 2 ]; then pair=33333,33334; else pair3=33335,33336; fi
    # Deliberately provide no input for any port. A superfluous read must fail.
    draft="$(printf '4\n0\n1\n1\n1\n' | python3 -EBs "$planner" draft /dev/null "$ver" "" "" "" "" "" \
        1 0 0 first-menu 1 0 0 "" "$pair" "$pair3" "" "" "" 2>/dev/null)" || fail=1
    if [ "$ver" = 2 ]; then
        chk "2.0 без вопросов 3.1" "$(sed -n '2p;9p;10p' <<< "$draft")" $'high\n33333\n33334'
    else
        chk "3.1 без вопросов 2.0" "$(sed -n '4p;11p;12p' <<< "$draft")" $'high\n33335\n33336'
    fi
done

checks="$(dirname "$INST")/overlay/bin/az_install_checks.py"
state="$(python3 -IB "$checks" state medium quic high web chrome 0 "" 1320 "" both)" || fail=1
chk "AWG_PRESET3 в state" "$(grep '^AWG_PRESET3=' <<<"$state")" "AWG_PRESET3='high'"
chk "AWG_TEMPLATE3 в state" "$(grep '^AWG_TEMPLATE3=' <<<"$state")" "AWG_TEMPLATE3='web'"

echo
echo "── Проверка портов 3.0 ─────────────────────────────────────────────────"
rc=0
error="$(python3 -IB "$checks" cli "" "" "" "" "" 30001,30002 30003,30001 2>&1)" || rc=$?
chk "отклоняет пересечение со слоем 2.0" "$rc" 2
if [[ "$error" != *"30001"* || "$error" == *"30003"* ]]; then
    echo "  ✘ неверно определён конфликтующий порт"
    fail=1
fi
out="$(python3 -EBs "$planner" preflight /dev/null both "" "" "" "" "" 30001,30002 30003,30004 "" 1 "" 010000 0)" || fail=1
chk "обе пары в исходном порядке" "$out" "30001:30002:30003:30004:end"

echo
echo "── Логика приоритета портов (эмуляция) ─────────────────────────────────"
pick() { echo RANDOM_PORT; }
t() { CLI="$1"; PIN="$2"; echo "${CLI:-${PIN:-$(pick)}}"; }
chk "явный порт сильнее всех"        "$(t 40000 30000)" "40000"
chk "закреплённый сильнее случайного" "$(t '' 30000)"    "30000"
chk "иначе случайный"                 "$(t '' '')"       "RANDOM_PORT"

echo
echo "── Синтаксис ───────────────────────────────────────────────────────────"
bash -n "$INST" && echo "  ✔ install.sh" || fail=1
bash -n "$INTG" && echo "  ✔ integration" || fail=1

echo
[ "$fail" = 0 ] && echo "═══ ВСЁ ЗЕЛЁНОЕ ═══" || echo "═══ ЕСТЬ ПАДЕНИЯ ═══"
exit $fail
