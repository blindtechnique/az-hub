#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# tests/run.sh — вся приёмка одним прогоном.
#
#   bash tests/run.sh            # всё
#   bash tests/run.sh obf        # только наборы, чьё имя содержит «obf»
#
# Ничего не устанавливает и не трогает систему: наборы работают на подставных
# systemctl/ip/python3 во временных каталогах и разбирают НАСТОЯЩИЕ файлы
# репозитория, а не свои копии. Поэтому прогон безопасен и на боевой машине.
set -uo pipefail

ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
cd "$ROOT" || exit 1
PY="${PYTHON:-python3}"
FILTER="${1:-}"
if [ -z "$FILTER" ]; then
    "$PY" tests/preflight.py || exit 1
fi

pass=0; fail=0; skipped=0; selected=0
FAILED=""

ok()   { printf '  \033[1;32m✔\033[0m %s\n' "$1"; pass=$((pass+1)); }
bad()  { printf '  \033[1;31m✘\033[0m %s\n' "$1"; fail=$((fail+1)); FAILED="$FAILED $1"; }
head_() { printf '\n\033[1m%s\033[0m\n' "$1"; }

# Логи GitHub Actions открываются только после входа, а аннотации публичны.
# Поэтому причину отказа дублируем аннотацией: она видна и в pull request,
# и снаружи, без доступа к логам.
annotate() {  # annotate <набор> <вывод>
    [ -n "${GITHUB_ACTIONS:-}" ] || return 0
    printf '::error title=%s::%s\n' "$1" \
        "$(printf '%s' "$2" | sed 's/%/%25/g; s/\r/%0D/g' | awk '{printf "%s%%0A", $0}')"
}

run() {  # run <имя> <команда…>
    local name="$1"; shift
    case "$name" in
        *"$FILTER"*) ;;
        *) skipped=$((skipped+1)); return 0 ;;
    esac
    local out rc suite reason
    selected=$((selected+1))
    out="$(timeout 300 "$@" 2>&1)"; rc=$?
    suite="${2:-}"
    if [[ "$suite" == -u ]]; then
        suite="${3:-}"
    elif [[ "$suite" == -m && "${3:-}" == unittest ]]; then
        suite="tests/${!#}"
    fi
    if [[ ( "$rc" == 0 || "$rc" == 5 ) && "$suite" == tests/test_*.py ]]; then
        if ! reason="$("$PY" tests/check_suites.py --result "$suite" <<<"$out" 2>&1)"; then
            rc=1
            out="$out"$'\n'"$reason"
        fi
    fi
    if [[ "$rc" == 0 && "$suite" == tests/test_* && -z "$out" ]]; then
        rc=1
        out="Нет результата проверки $suite"
    fi
    # Аннотации из вывода набора переиздаём ВСЕГДА, а не только при падении.
    # run() захватывает stdout, поэтому `::notice` от набора, который успешно
    # пропустил свою главную часть (нет unshare), до раннера не доходил — и
    # пропуск выглядел пройденной проверкой. Это ровно та ложная зелень, ради
    # которой наборы и писались.
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
        printf '%s\n' "$out" | grep '^::notice' || true
    fi
    if [ "$rc" = 0 ]; then
        ok "$name"
    else
        [ "$rc" = 124 ] && out="$out"$'\n'"(превышен лимит 300 с)"
        bad "$name"
        printf '%s\n' "$out" | tail -25 | sed 's/^/      /'
        annotate "$name" "$(printf '%s\n' "$out" | tail -25)"
    fi
}

head_ "Синтаксис"
syn=0
while IFS= read -r f; do
    bash -n "$f" 2>/dev/null || { printf '  ✘ %s\n' "$f"; syn=1; }
done < <(git ls-files '*.sh' 2>/dev/null || find . -name '*.sh' -not -path './.git/*')
[ "$syn" = 0 ] && ok "bash -n по всем .sh" || bad "bash -n по всем .sh"

pyc="$("$PY" -m compileall -q bot overlay tests vless 2>&1)"
if [ -z "$pyc" ]; then ok "py_compile по всем .py"; else bad "py_compile по всем .py"; printf '%s\n' "$pyc" | sed 's/^/      /'; fi
run "GitHub Actions и Dependabot" "$PY" tests/test_workflows.py
run "AZ Hub · метрики и полнота CI" "$PY" tests/test_operations.py

head_ "Установщик"
run "alpha installer" bash tests/test_alpha_install.sh
run "AZ Hub: очистка окружений бота" "$PY" tests/test_bot_envs.py
run "AZ Hub: подпись выпусков и SBOM" "$PY" tests/test_signed_release.py
run "AZ Hub: установка изолированного бота" "$PY" tests/test_bot_installation.py
run "AZ Hub: код служб доступен только для чтения" "$PY" tests/test_service_code.py
run "AZ Hub: перенос данных и откат" "$PY" tests/test_state_layout.py
run "AZ Hub: журнал этапов восстановления" "$PY" tests/test_recovery_progress.py
run "Безопасная установка бота и DKMS" "$PY" tests/test_security122.py
run "AWG 2.0 при смене ядра" "$PY" tests/test_kmod_guard.py
run "Ввод в мастере через терминал" "$PY" tests/test_prompt.py
run "Безопасное удаление AZ Hub" "$PY" tests/test_uninstall.py
run "Защита соседних служб и проверка конфликтов" "$PY" tests/test_host_guard.py
run "Выбор AWG и VLESS при первой установке" "$PY" tests/test_install_components.py
run "Мастер установки AZ Hub и проверка перед применением" "$PY" tests/test_install_wizard.py
run "Модули установщика и совместимость CLI" "$PY" tests/test_install_modules.py
run "Установка AWG: модульный патч и возобновление" "$PY" tests/test_integration_split.py
run "Модули Доктора и совместимость CLI" "$PY" tests/test_doctor_modules.py
run "Доктор · маршруты, причины и откат исправлений" "$PY" tests/test_doctor_guided.py
run "Доктор · DNS, смена IP, сравнение VPS и восстановление" "$PY" tests/test_doctor_network.py
run "Страница подключения · ссылка поддержки в боте и CLI" "$PY" tests/test_page_support.py
run "Full VPN DNS and compact AWG QR" "$PY" tests/test_dns_qr.py
run "INCY и общие подписки" "$PY" tests/test_incy.py
run "Выбор входа VLESS и профиль Авто" "$PY" tests/test_subscription_points.py
run "Ключи AmneziaVPN и ссылки INCY" "$PY" tests/test_amnezia_export.py
run "VLESS: профили, изоляция, подписки и откат" "$PY" tests/test_vless.py
run "REALITY и HTTPS на одном порту" "$PY" tests/test_entry.py
run "AZ Hub: настройки протоколов и списки через отдельную службу" "$PY" tests/test_bot_settings_service.py
run "AZ Hub: проверка ревизии AntiZapret без установки" "$PY" tests/test_base_review.py
run "AZ Hub: защита списков AntiZapret при сбое загрузки" "$PY" tests/test_list_guard.py
run "AZ Hub: проверка и откат правил DNS AntiZapret" "$PY" tests/test_dns_guard.py
run "AZ Hub: ревизия поставки и загрузка списков при восстановлении" "$PY" tests/test_recovery_delivery.py
run "AZ Hub: Доктор и обновления без root у бота" "$PY" tests/test_bot_maintenance.py
run "AZ Hub: администраторы и персональные уведомления через отдельную службу" "$PY" tests/test_bot_admin_service.py
run "AZ Hub: Telegram ID, приглашения и доступ только к своим карточкам" "$PY" tests/test_client_portal.py
run "AZ Hub: заявки клиентов и однократное подтверждение" "$PY" tests/test_client_requests.py
run "AZ Hub: именованные шаблоны подключений и первый доступ" "$PY" tests/test_connection_templates.py
run "AZ Hub: приватность обращений и однократный ответ" "$PY" tests/test_client_support.py
run "AZ Hub: личные устройства, сброс HWID и потеря" "$PY" tests/test_client_hwid.py
run "AZ Hub: возврат клиентского меню после отката и сохранность обеих баз" "$PY" tests/test_portal_rollback.py
run "AZ Hub: геолокация через отдельную службу" "$PY" tests/test_bot_geo_service.py
run "AZ Hub: привилегированная служба компонентов" "$PY" tests/test_bot_component_service.py
run "AZ Hub: обнаружение и принятие MTProxyL" "$PY" tests/test_mtproxyl.py
run "AZ Hub: проверка Telemt и ссылок" "$PY" tests/test_mt_telemt.py
run "AZ Hub: пользователи MTProxyL и откат" "$PY" tests/test_mt_users.py
run "AZ Hub: MTProxyL в Docker и темы Selfmask" "$PY" tests/test_mt_external.py
run "AZ Hub: MTProxyL в карточке Telegram" "$PY" tests/test_mt_bot_card.py
run "AZ Hub: MTProxyL в консоли" "$PY" tests/test_mt_cli_card.py
run "AZ Hub: доустановка компонентов из бота" "$PY" tests/test_bot_components.py
run "AZ Hub · отдельная установка AWG 2.0 и 3.1" "$PY" -m unittest discover -s tests -p test_awg_only.py
run "AZ Hub · формат и адаптер сторонней панели AWG" "$PY" tests/test_awg_panel.py
run "AZ Hub · проверка имеющегося сертификата" "$PY" tests/test_site_certificate.py
run "AZ Hub · звонки WhatsApp и сохранение DCO" "$PY" tests/test_whatsapp.py
run "Доктор · готовность к перезагрузке и модули DCO" "$PY" tests/test_reboot.py
run "VLESS и общая скорость карточки" "$PY" tests/test_vless_speed.py
run "OpenVPN и скорость при смене адреса" "$PY" tests/test_ovpn_speed.py
run "AZ Hub: общая квота и сессии OpenVPN" "$PY" tests/test_hub_quota.py
run "AZ Hub: общий срок, пауза и продление" "$PY" tests/test_hub_access.py
run "AZ Hub: права отдельных подключений и сверка режимов" "$PY" tests/test_connection_policy.py
run "AZ Hub: матрица подключений в боте" "$PY" tests/test_client_connections.py
run "AZ Hub: выбор приложений в боте" "$PY" tests/test_app_choices_bot.py
run "AZ Hub: приложения при создании профиля" "$PY" tests/test_profile_defaults.py
run "AZ Hub: карточки, объединение и видимость описаний" "$PY" tests/test_hub_inventory.py
run "AZ Hub: совместимость модулей реестра, CLI и старых подтверждений" "$PY" tests/test_registry_split.py
run "AZ Hub: выборочная сборка карточки и проверка всего реестра" "$PY" tests/test_registry_selective.py
run "AZ Hub: постоянные идентификаторы клиентов, устройств и серверов" "$PY" tests/test_hub_identity.py
run "AZ Hub: перенос карточки между VPS в боте и CLI" "$PY" tests/test_move_vps.py
run "AZ Hub: управление VPS и подготовленный резерв" "$PY" tests/test_nodes.py
run "AZ Hub: отдельное управление, подключение VPS и создание по шаблону" "$PY" tests/test_nodes_workflow.py
run "AZ Hub: общий /my, управляющая служба и наблюдение за VPS" "$PY" tests/test_nodes_portal.py
run "AZ Hub: аварийная копия, изоляция и прежние адреса" "$PY" tests/test_node_recovery.py
run "AZ Hub: группы резервирования, сверка и удаление VPS" "$PY" tests/test_nodes_groups.py
run "AZ Hub: внешний вход и пассивный антисканер" "$PY" tests/test_ingress.py
run "AZ Hub: свой nginx-stream, MTProxyL и сохранность сторонних правил" "$PY" tests/test_relay.py
run "AZ Hub: перенос VLESS и HWID" "$PY" tests/test_move_vless.py
run "AZ Hub: привязки Telegram при переносе" "$PY" tests/test_move_telegram.py
run "AZ Hub: перенос трафика по идентификаторам" "$PY" tests/test_move_traffic.py
run "AZ Hub: разрывы связи при переносе между ВМ" "$PY" tests/test_move_transport.py
run "AZ Hub: перенос одной карточки и возврат" "$PY" tests/test_move_card.py
run "AZ Hub: перенос WG и AWG" "$PY" tests/test_move_wg.py
run "AZ Hub: перенос сертификатов и запретов OpenVPN" "$PY" tests/test_move_ovpn.py
run "AZ Hub: перенос счётчиков WG, AWG и OpenVPN" "$PY" tests/test_move_native_traffic.py
run "AZ Hub: смешанная карточка, INCY и возврат на исходную ВМ" "$PY" tests/test_move_mixed.py
run "AZ Hub: формат сообщений и направления трафика" "$PY" tests/test_message_format.py
run "AZ Hub: создание и отзыв профилей в Telegram" "$PY" tests/test_profile_actions.py
run "AZ Hub: удаление карточки из меню Telegram и CLI" "$PY" tests/test_client_delete.py
run "AZ Hub: два администратора во время Доктора и бэкапа" "$PY" tests/test_bot_concurrency.py
run "AZ Hub: отдельная установка страницы и откат" "$PY" -u tests/test_page_setup.py
run "Страница 404 и служебные ответы nginx" "$PY" tests/test_home_http.py
run "AZ Hub: архив, откат и перенос" "$PY" tests/test_hub_backup.py
run "AZ Hub: обрыв восстановления AWG и OpenVPN" "$PY" tests/test_restore_guard.py
run "AZ Hub: расписания, отчёты и консоль" "$PY" tests/test_schedules.py
run "AZ Hub: личные уведомления и права" "$PY" tests/test_notifications.py
run "AZ Hub: управление клиентами через SSH и навигация в терминале" "$PY" tests/test_console.py
run "AZ Hub: каналы обновлений и восстановление из консоли" "$PY" tests/test_console_maintenance.py
run "AZ Hub: Telegram в консоли только с установленным ботом" "$PY" tests/test_console_telegram.py
run "Xray: сравнение ревизий и уведомления без сетевых запросов" "$PY" tests/test_xray_watch.py
run "AZ Hub: права общей страницы и выдача файлов" "$PY" tests/test_hub_share.py
if command -v node >/dev/null && node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)'; then
    run "AZ Hub: переключение подключений и QR" node tests/test_connection_page.mjs
    run "AZ Hub: длинные QR с имитацией QUIC" node tests/test_qr_page.mjs
fi
run "askyn: ответ на вопрос про бота не теряется" \
    bash tests/test_install_askyn.sh install.sh
run "слои: раздельные пресеты и порты 2.0/3.0" \
    bash tests/test_install_layers.sh install.sh patches/antizapret-awg-integration.sh
run "выбор заголовков ядра и проверка DKMS перед перезагрузкой" \
    bash tests/test_kernel_headers.sh
run "модуль: «не собрался» и «собран не под это ядро» звучат по-разному" \
    bash tests/test_kmod_kernel.sh
run "метка поколения модуля: порядок объявления, разбор версии PPA, формат" \
    bash tests/test_kmod_stamp.sh
run "пины апстрима: установщик и проверка говорят одно и то же" \
    bash tests/test_upstream_pins.sh
run "патч сигнатуры setup_udp_tunnel_sock: порядок, трубы, оговорка про apt" \
    bash tests/test_kmod_udp_sig.sh

head_ "Обфускация"
run "приоритет явных флагов над сохранённым профилем" \
    bash tests/test_obf_preset.sh overlay/bin/awg-obfuscation.sh
run "перезапуск после --apply и код возврата" \
    bash tests/test_obf_restart.sh overlay/bin/awg-obfuscation.sh
run "AWG2: цели, живой профиль, сохранность ключей и поставка verifier" \
    "$PY" tests/test_awg2_profile.py
run "--preset не затирает ответы, которых не спрашивал" \
    bash tests/test_state_preserve.sh
run "regen-all: пропущенный слой слышен и виден по коду" \
    bash tests/test_regen_skip.sh
run "приватные ключи клиентов закрыты, и старые конфиги чинятся" \
    bash tests/test_secret_perms.sh
run "--help печатает справку, а не все комментарии файла" \
    bash tests/test_help.sh

head_ "Диагностика"
run "deep: DNS до namespace, ошибки этапов, очистка и userspace AWG3" \
    "$PY" tests/test_doctor_deep.py
run "слой 3.0: оба интерфейса и разные причины отказа" \
    bash tests/test_doctor_v3.sh overlay/bin/awg-doctor.sh

head_ "Матрица переходов"
run "из какого состояния каким действием и что при этом сохраняется" \
    bash tests/test_transitions.sh

head_ "Обфускация: границы"
run "окно junk-пакетов и неизменность на рабочем MTU" "$PY" tests/test_junk_range.py
run "AWG: ошибки UAPI, статистики и вывода CLI" "$PY" tests/test_awg_cli_errors.py

head_ "Модель согласованности"
run "CONSISTENCY.md сверен с кодом в обе стороны" \
    bash tests/test_consistency_doc.sh

head_ "Согласованность состояния"
run "ключи и пиры: клиент без пира, сирота, дубликат адреса, чужой ключ сервера" \
    bash tests/test_consistency.sh

head_ "Апстрим"
run "блокеры переезда в ядро: отчёт честен в обе стороны, кэш бережёт лимит" \
    bash tests/test_upstream_blockers.sh

head_ "Адрес сервера"
run "сверка хоста у клиентов и угаданный приватный адрес" \
    bash tests/test_endpoint.sh

head_ "Бэкап и восстановление"
run "архив содержит клиентские ключи, а отказ доезжает до кода возврата" \
    bash tests/test_restore_integrity.sh
run "доктор целиком: исправный сервер молчит, сломанный говорит" \
    bash tests/test_doctor_e2e.sh
run "DNS-view пишутся в формате ванили, а отказ слышен" \
    bash tests/test_knot_view.sh

head_ "Прерывание reconfigure"
run "сервер на новом профиле, клиенты на старом — и это видно" \
    bash tests/test_reconfigure_interrupt.sh

head_ "Прерывание настоящей миграции"
run "прерванная миграция доделывается повторным запуском" \
    bash tests/test_migrate_interrupt.sh

head_ "Инвариант портов"
run "порт объявленный, записанный и у клиентов — один" bash tests/test_ports.sh

head_ "Прерывание операций"
run "повторный запуск после смерти посередине приводит к согласованному состоянию" \
    bash tests/test_interrupt.sh

head_ "Аудит shell-паттернов"
run "новых мест того же класса не появилось" "$PY" tests/audit_shell_patterns.py

head_ "Ловушки bash"
run "занятые порты и адреса, конфиг без ключа"     bash tests/test_bash_traps.sh

head_ "Сухой прогон"
run "--plan показывает то, что будет, и не трогает диск" \
    bash tests/test_plan.sh

head_ "Переход между ветками"
run "конфиги слоя 2.0 переживают переход с main" \
    bash tests/test_migration_main_to_beta.sh

head_ "Проверка обновлений"
run "таблица компонентов сравнивает со своей веткой" \
    bash tests/test_upstream_branch.sh overlay/bin/awg-upstream-check.sh
run "кнопка в боте сравнивает со своей веткой" \
    "$PY" tests/test_update_branch.py

run "AmneziaWG 3.1, совместимость и откат" "$PY" tests/test_awg31.py
run "Independent parallel 3.1" "$PY" -u tests/test_parallel31.py
run "AWG — выбор маскировки в боте" "$PY" tests/test_bot_testa.py

head_ "Бот"
run "меню обфускации: предупреждение, фон, исход" "$PY" tests/test_bot_obfuscation.py
run "AZ Hub: чтение реестра без прав root" "$PY" tests/test_registry_reader.py
run "AZ Hub: подтверждения, права и обрывы связи с реестром" "$PY" tests/test_registry_ipc.py
run "AZ Hub: подтверждение изменений через службу ограничений" "$PY" tests/test_bot_limits_service.py
run "AZ Hub: архивы и расписания через отдельную службу" "$PY" tests/test_bot_archive_service.py
run "AZ Hub: выдача конфигов и страницы через отдельную службу" "$PY" tests/test_bot_delivery_service.py
run "AZ Hub: профили и устройства через отдельную службу" "$PY" tests/test_bot_profiles_service.py
run "постраничный список клиентов"                "$PY" tests/test_bot_paging.py
run "пояснение про «version 3.1» у слоя 3.0"      "$PY" tests/test_bot_v3_note.py

head_ "Статистика"
run "карточка клиента суммирует его интерфейсы" "$PY" tests/test_stats_client.py
run "Статистика: совместимость модулей и транзакций" "$PY" tests/test_stats_split.py
run "VLESS: совместимость модулей и команд" "$PY" tests/test_vless_split.py
run "VLESS: общая история, сбросы счётчиков и диагностика" "$PY" tests/test_vless_stats.py
run "VLESS: обновление инструментов без изменения AWG" "$PY" tests/test_vless_management.py
run "счётчик считает людей, а не конфиги"       "$PY" tests/test_stats_overview.py

run "Безопасное обновление из меню и Telegram" python3 tests/test_update_ui.py
run "Единое обновление установленных компонентов" python3 tests/test_hub_update.py
run "Восстановление после SIGKILL" python3 tests/test_sigkill.py
run "Обновление с проверкой" python3 tests/test_safe_update.py
run "Архивы и сроки" python3 tests/test_release.py

printf '\n\033[1m%s\033[0m\n' "Итог"
printf '  прошло %d, упало %d' "$pass" "$fail"
[ "$skipped" -gt 0 ] && printf ', пропущено по фильтру %d' "$skipped"
printf '\n'
if [ "$selected" = 0 ]; then
    printf 'Нет наборов для фильтра %s\n' "$FILTER" >&2
    exit 1
fi
if [ "$fail" != 0 ]; then
    printf '  упавшие:%s\n' "$FAILED"
    exit 1
fi
