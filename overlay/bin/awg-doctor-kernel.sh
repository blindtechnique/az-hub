#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Модуль awg-doctor.sh. Состояние и поколение модуля ядра AmneziaWG 2.0.

# ── kernel-модуль слоя 2.0 ──────────────────────────────────────────────────
# Описывает состояние самой машины, а не копию значения, поэтому в таблице
# модели согласованности его нет — он в явном списке исключений
# NOT_IN_TABLE (tests/test_consistency_doc.sh), рядом с check_iface.
#
# Прежняя проверка умела одно: «модуль недоступен — dkms status». Этого мало.
# Она отправляла владельца сравнивать список ядер с `uname -r` руками, а
# разница между «не собрался ни разу» и «собран, но не под ЭТО ядро»
# существенная: второе случается после обычного обновления ядра, корень — в
# отсутствии заголовков текущего ядра, и лечится пересборкой, а не переустановкой.
#
# Измерено на боевом сервере: модуль собран для 6.8.0-146, 6.8.0-147 и
# 7.0.0-28, загружено 7.0.0-38, `modinfo` его не находит, оба юнита слоя
# failed, 62 клиента без связи. Ваниль при этом работала — ей нужен штатный
# wireguard, — поэтому беда читалась как «сломался только AmneziaWG», и на её
# поиск ушло полчаса переписки вместо одной строки диагностики.
#
# Ядра берём по файлам модуля на диске, а не из `dkms status`: так проверка
# верна и там, где модуль собирается из исходников обычным make и dkms о нём
# ничего не знает.
check_kmod() {
    local cur; cur="$(uname -r)"
    if modinfo amneziawg >/dev/null 2>&1; then
        ok "модуль amneziawg собран — $(kmod_generation)"
        return 0
    fi
    # ProtectKernelModules hides the module tree from the diagnostics service.
    # A running module proves availability now, not a successful build for the next boot.
    if [ "${AZ_DOCTOR_ISOLATED:-}" = 1 ] && [ ! -d "/lib/modules/$cur" ]; then
        if [ -d "${AWG_SYS_MODULE:-/sys/module}/amneziawg" ]; then
            ok "модуль amneziawg загружен · ядро $cur"
        else
            warn "модуль amneziawg не загружен" "Каталог модулей скрыт от бота. Проверьте сборку через awg-doctor по SSH."
        fi
        return 0
    fi
    # `|| true` обязателен: без единого файла find отдаёт ненулевой код, и под
    # pipefail подстановка унесла бы его наружу — а «модуля нет нигде» это
    # законное состояние, ради которого ветка ниже и написана.
    local built
    built="$(find /lib/modules -maxdepth 4 -name 'amneziawg.ko*' -printf '%h\n' 2>/dev/null \
        | sed 's#^/lib/modules/##; s#/.*##' | sort -u | tr '\n' ' ' || true)"
    local hdr="есть"
    [ -d "/lib/modules/$cur/build" ] || hdr="НЕТ"
    if [ -n "$built" ]; then
        bad "модуль amneziawg собран для ${built}— а загружено $cur" \
            "слой 2.0 не поднимется: это kernel-модуль. Заголовки текущего ядра: $hdr. Поставить их и пересобрать модуль под $cur (dkms autoinstall -k $cur, либо переустановкой слоя, если модуль собирается из исходников)"
    else
        bad "модуль amneziawg не собран ни для одного ядра" \
            "заголовки текущего ядра: $hdr. Смотри dkms status и /var/lib/dkms/amneziawg/*/build/make.log"
    fi
}

# Какое поколение модуля установлено. Печатается рядом с «собран», потому что
# «собран» не отвечает на вопрос КАКОЙ, а здесь разница дорогая: 4680320 — та
# ревизия, на которую заведена upstream #215 и которая не собралась на боевом
# ядре после обновления; 4569c4c несёт пять влитых фиксов (#213, #217, #223,
# #224, #232). Для этого слоя вопрос острее, чем для awg3: модуль приходит
# пакетом из PPA, пина нет и быть не может, значит поколение меняется само.
#
# Ловушка измерена в треде #215 и стоила отдельного прогона: `modinfo version`
# у 4569c4c и у 4680320 ОДИНАКОВ — оба сообщают 3.1.20260812. Значит version
# на вопрос о поколении не отвечает, и выдавать его за ответ нельзя. Различают
# только srcversion и версия пакета. Поэтому ИСТОЧНИК показаний называется
# всегда: «по метке установщика» и «по version» — показания разной силы.
#
# Труб здесь нет сознательно. `modinfo -F … | head -1` под pipefail отдаёт 141:
# head выходит по первой строке, modinfo получает SIGPIPE — и подстановка
# унесла бы отказ наружу на ровном месте. Этот класс в проекте уже ловили.
kmod_generation() {
    # Путь метки переопределяем: иначе проверку нельзя прогнать на стенде, а
    # непроверяемая диагностика врёт ровно тогда, когда на неё смотрят.
    local stamp="${AWG_KMOD_STAMP:-/opt/src/.amneziawg-kmod.ref}" tag sha pkg ver src
    if [ -f "$stamp" ]; then
        tag="$(cut -f1 "$stamp" 2>/dev/null || true)"
        sha="$(cut -f2 "$stamp" 2>/dev/null || true)"
        if [ -n "$tag" ]; then
            printf 'ревизия %s (%s), по метке установщика' "$tag" "${sha:-?}"
            return 0
        fi
    fi
    pkg="$(dpkg-query -W -f='${Version}' amneziawg-linux-kmod 2>/dev/null || true)"
    if [ -n "$pkg" ]; then
        printf 'пакет PPA %s' "$pkg"
        return 0
    fi
    ver="$(modinfo -F version amneziawg 2>/dev/null || true)";    ver="${ver%%$'\n'*}"
    src="$(modinfo -F srcversion amneziawg 2>/dev/null || true)"; src="${src%%$'\n'*}"
    printf 'version %s, srcversion %s; по version поколение НЕ определяется — 4680320 и 4569c4c сообщают одно и то же' \
        "${ver:-неизвестна}" "${src:-неизвестна}"
}
