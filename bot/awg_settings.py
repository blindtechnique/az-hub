"""AWG settings, confirmations and background job results."""
import asyncio
import html
import os
from pathlib import Path
import shlex



def obf_env(services_env) -> dict:
    """awg-obfuscation.sh по умолчанию смотрит на antizapret.conf/vpn.conf,
    а в parallel-режиме серверные конфиги зовутся antizapret-awg/vpn-awg —
    передаём точные пути из services.env."""
    env = dict(os.environ)
    az, vpn = "antizapret", "vpn"
    az3, vpn3 = "antizapret-awg3", "vpn-awg3"
    try:
        for line in Path(services_env).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("AZ_IFACE="):
                az = line.split("=", 1)[1].strip("'\"")
            elif line.startswith("VPN_IFACE="):
                vpn = line.split("=", 1)[1].strip("'\"")
            elif line.startswith("AZ3_IFACE="):
                az3 = line.split("=", 1)[1].strip("'\"")
            elif line.startswith("VPN3_IFACE="):
                vpn3 = line.split("=", 1)[1].strip("'\"")
    except OSError:
        pass
    env["AWG_AZ_CONF"] = f"/etc/amnezia/amneziawg/{az}.conf"
    env["AWG_VPN_CONF"] = f"/etc/amnezia/amneziawg/{vpn}.conf"
    # слой 3.0 — свои интерфейсы и свой профиль (файлы obfuscation3.*)
    env["AWG3_AZ_CONF"] = f"/etc/amnezia/amneziawg/{az3}.conf"
    env["AWG3_VPN_CONF"] = f"/etc/amnezia/amneziawg/{vpn3}.conf"
    return env


# пресеты те же, что предлагает установщик; router и low объявлены без
# header protection, паддинга и таймингов — на слое 3.0 это означает, что
# он обфусцирует ровно как 2.0
OBF_PRESETS = ("router", "low", "medium", "high", "paranoid")
OBF_WEAK_FOR_V3 = ("router", "low")


def profile_label(services_env, version):
    """Show only public preset names, never the obfuscation parameters or keys."""
    suffix = {"2": "", "3": "3", "31": "31"}[version]
    path = Path(services_env).with_name("obfuscation" + suffix + ".meta")
    unknown = "Пресет не определён"
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
            return unknown
        meta = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key in ("META_PRESET", "META_TEMPLATE"):
                if key in meta:
                    return unknown
                meta[key] = value.strip().strip("'\"")
    except (OSError, UnicodeError):
        return unknown
    preset = meta.get("META_PRESET")
    if preset not in OBF_PRESETS:
        return unknown
    text = "Пресет · " + preset
    if "META_TEMPLATE" in meta:
        template = meta["META_TEMPLATE"] or "auto"
        if template in ("auto", "quic", "tls", "web", "voip", "dns", "mixed"):
            text += " · Шаблон · " + ("авто" if template == "auto" else template)
    return text


def layer_client_count(v3, run, client_sh, name_re):
    """Сколько ЛЮДЕЙ потеряют доступ при смене профиля этого слоя.

    None — определить не удалось. Это не то же самое, что «клиентов нет».

    Считаем имена, а не конфиги: у одного человека их обычно два (split и
    полный туннель), и «сломается 2 конфига» звучит совсем не так, как
    «сломается доступ у одного человека»."""
    names = set()
    for svc in (("antizapret3", "vpn3") if v3 else ("antizapret", "vpn")):
        # rc проверяем: awg_names его отбрасывает, и любая ошибка давала
        # успокоительный ноль ровно тогда, когда со слоем что-то не так
        rc, out, _ = run([client_sh, "list", svc])
        if rc != 0:
            return None
        names.update(s.strip() for s in out.splitlines() if name_re.fullmatch(s.strip()))
    return len(names)


def apply_cmd(v3, preset, tpl, mode, parallel, *, services_env, obf_sh, client_sh, result_file) -> list:
    """Команда для transient-юнита: сменить профиль слоя и перевыпустить конфиги.

    systemd-run НЕ наследует окружение бота, поэтому пути к серверным конфигам
    передаём в самой командной строке. Без них awg-obfuscation.sh пойдёт в
    antizapret.conf/vpn.conf ванильного AntiZapret и перепишет чужой слой.

    regen-all не выполняется, если профиль не лёг на сервер вовсе: иначе
    клиентам раздались бы конфиги от профиля, которого там нет. А вот при коде 3
    («в файлы легло, до туннеля не доехало») он нужен: конфиг сервера уже
    изменился, и клиенты обязаны за ним последовать.

    Исход пишется в файл, а не в лог: юнит запущен с --collect и до опроса не
    доживает, а хвост лога забивает regen-all — по строке на каждый конфиг.
    """
    env = obf_env(services_env)
    keys = ("AWG3_AZ_CONF", "AWG3_VPN_CONF") if v3 else ("AWG_AZ_CONF", "AWG_VPN_CONF")
    parts = ["%s=%s" % (k, shlex.quote(env[k])) for k in keys]
    parts.append(shlex.quote(obf_sh))
    if v3:
        parts.append("--v3")
    # --regenerate обязателен даже при смене пресета. Без него host, MTU и fp
    # берутся из дефолтов скрипта, и первая же смена профиля из бота стирает
    # Endpoint и MTU, записанные установщиком. Явный --preset при этом сильнее
    # сохранённого — ради этого и делался приоритет флагов.
    if parallel:
        # Ignore legacy interface overrides. --v31 resolves only its own targets.
        parts = [shlex.quote(obf_sh), "--v31"]
    parts.append("--regenerate")
    if preset:
        parts += ["--preset", shlex.quote(preset)]
        if tpl and tpl != "auto":
            parts += ["--template", shlex.quote(tpl)]
    if mode:
        if not v3 or mode not in ("on", "omit"):
            raise ValueError("Неизвестный режим awg3")
        parts += ["--random-trailers", mode, "--disable-cookies", mode]
    parts.append("--apply")
    r = shlex.quote(result_file)
    # Код 3 от обфускатора = «в файлы легло, до туннеля не доехало». Клиентам
    # всё равно надо раздать то, что теперь в конфиге сервера, поэтому regen-all
    # выполняется и здесь — но исход помечается отдельно.
    return ["bash", "-c", "\n".join([
        ": > " + r,
        " ".join(parts),
        "rc=$?",
        'if [ "$rc" = 0 ]; then ph=applied',
        'elif [ "$rc" = 3 ]; then ph=unconfirmed',
        "else echo result=apply_failed > " + r + "; exit 1",
        "fi",
        "if " + shlex.quote(client_sh) + " regen-all " + ("awg31" if parallel else "awg3" if v3 else "awg2") + "; then echo result=$ph > " + r,
        "else echo result=regen_failed > " + r + "; exit 1",
        "fi",
    ])]


def obf_result(result_file) -> str:
    """Исход операции — из файла, а не из хвоста лога.

    regen-all печатает по строке на каждый клиентский конфиг: на сотне людей
    это сотни строк ПОСЛЕ предупреждений обфускатора, и предупреждения
    гарантированно выпадают из окна лога. Кода возврата тоже не остаётся —
    юнит запущен с --collect и до опроса не доживает."""
    try:
        for line in Path(result_file).read_text(encoding="utf-8").splitlines():
            if line.startswith("result="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def obf_result_note(res: str, ver: str, logf: str) -> str:
    if res == "applied":
        return (f"✅ Профиль слоя {ver} применён, конфиги клиентов пересозданы.\n"
                f"⚠️ Каждому клиенту слоя {ver} нужно заново скачать и импортировать "
                f"конфиг.\nПорты и ключи не менялись.")
    if res == "unconfirmed":
        return (f"⚠️ Профиль записан и конфиги пересозданы, но демон не подтвердил "
                f"параметры 3.0 — туннель может работать как 2.0.\nЛог: {logf}")
    if res == "regen_failed":
        return (f"❌ Сервер уже на новом профиле, а конфиги клиентов пересоздать не "
                f"удалось: клиенты слоя {ver} сейчас без связи.\n"
                f"Повтори вручную: <code>awg-client regen-all</code>\nЛог: {logf}")
    if res == "apply_failed":
        return (f"❌ Профиль не применён. Конфиги клиентов НЕ трогались.\nЛог: {logf}")
    return (f"❓ Операция завершилась, но исход неизвестен (юнит убит?).\n"
            f"Проверь состояние: 🩺 Диагностика.\nЛог: {logf}")


def read_profile(run, obf_sh, services_env, version):
    if version == "31":
        return run([obf_sh, "--v31", "--show"])
    args = [obf_sh, "--v3", "--show"] if version == "3" else [obf_sh, "--show"]
    return run(args, env=obf_env(services_env))


async def menu(c, d, *, show, run, layers_available, primary_version, has_parallel31,
               layer_client_count, obf_apply_cmd, obf_result, start_bg_unit, watch_unit,
               log_tail, log_dir, obf_sh, services_env, view=None, prepare=None, read_preset=None):
    from bot_keyboard import back, kb
    import bot_jobs

    async def preset_label(key):
        if read_preset:
            text = await read_preset(key)
        elif services_env:
            text = await asyncio.to_thread(profile_label, services_env, key)
        else:
            text = "Пресет не определён"
        return html.escape(text)

    async def current(version):
        if view is not None:
            try:
                return (await view("view", kind=version))["text"]
            except ValueError as exc:
                return str(exc)
        _, out, err = await bot_jobs.shared_read(asyncio.to_thread, read_profile, run, obf_sh, services_env, version)
        return out or err

    # ── перенастройка обфускации кнопками (порты и клиентские ключи не меняются)
    #    reconf:*  — слой 2.0, reconf3:* — слой 3.0. Шаги и вид меню одинаковые.
    if d == "reconf:preset":
        _l2, _l3 = layers_available()
        if _l3 and _l2:
            # оба слоя: сперва спрашиваем, какому менять профиль
            return await show(c, "🛠 <b>Перенастройка обфускации</b>\nКакой слой:",
                              kb([[("AmneziaWG 2.0", "reconf:preset:2")],
                                  [("AmneziaWG " + primary_version(), "reconf3:preset")],
                                  back("upd:menu")]))
        if _l3 and not _l2:
            d = "reconf3:preset"
    if d in ("reconf:preset", "reconf:preset:2", "reconf3:preset"):
        p = "reconf3" if d.startswith("reconf3") else "reconf"
        ttl = " " + primary_version() if p == "reconf3" else ""
        # Для слоя 3.0 «поменьше шума» значит не то, что для 2.0: router и low
        # объявлены с header_protection=False, content_padding=None и
        # timings=False. Выбрав их, владелец получает слой 3.0 без единого
        # признака 3.0 — и потом ищет поломку там, где её нет.
        hint = ("\n\n⚠️ <b>router</b> и <b>low</b> — без header protection, "
                "паддинга и таймингов: без опций 3.1 слой работает как 2.0.\n"
                "Полный набор функций начинается с <b>medium</b>." if p == "reconf3" else "")
        return await show(c, f"🛠 <b>Перенастройка обфускации{ttl}</b>\n"
                          f"{await preset_label('3' if p == 'reconf3' else '2')}\nВыберите интенсивность.{hint}",
                          kb([[("router", f"{p}:p:router"), ("low", f"{p}:p:low")],
                              [("medium", f"{p}:p:medium"), ("high", f"{p}:p:high")],
                              [("paranoid", f"{p}:p:paranoid")], back("component:3" if p == "reconf3" else "component:2")]))
    if d.startswith("reconf:p:") or d.startswith("reconf3:p:"):
        p, _, preset = d.split(":", 2)
        if preset not in OBF_PRESETS:
            return
        return await show(c, f"{await preset_label('3' if p == 'reconf3' else '2')}\nНовый пресет · <b>{preset}</b>. Выберите шаблон.",
                          kb([[("авто", f"{p}:t:{preset}:auto"),
                               ("quic", f"{p}:t:{preset}:quic"),
                               ("tls", f"{p}:t:{preset}:tls")],
                              [("web", f"{p}:t:{preset}:web"),
                               ("voip", f"{p}:t:{preset}:voip"),
                               ("dns", f"{p}:t:{preset}:dns")],
                              [("mixed", f"{p}:t:{preset}:mixed")],
                              back("reconf3:preset" if p == "reconf3" else "reconf:preset:2")]))
    if d.startswith("reconf:t:") or d.startswith("reconf3:t:") \
            or d in ("obf:regen", "obf:regen:3", "obf:31:on", "obf:31:omit"):
        # Шаг подтверждения. Раньше выбор шаблона применял профиль СРАЗУ, и одно
        # случайное нажатие отключало всех клиентов слоя без единого вопроса.
        # Кнопка «новые сигнатуры» делала то же самое и вовсе без экрана: она
        # зовёт --regenerate, а тот сам ставит APPLY=1 и перезапускает интерфейсы.
        mode = d.split(":")[-1] if d.startswith("obf:31:") else ""
        if mode:
            v3, preset, tpl = True, "", ""
            go = "obf:31:go:" + mode
            btn, home = "Да, сменить antizapret3 и vpn3", "component:3"
        elif d.startswith("obf:regen"):
            v3, preset, tpl = d.endswith(":3"), "", ""
            go = "obf:regen:go:3" if v3 else "obf:regen:go"
            btn, home = "🎲 Да, перевыпустить сигнатуры", "component:3" if v3 else "component:2"
        else:
            p, _, preset, tpl = d.split(":", 3)
            v3 = p == "reconf3"
            go = f"{p}:go:{preset}:{tpl}"
            btn, home = "✅ Да, сменить профиль", f"{p}:p:{preset}"
        ver, other = ("3.x (antizapret3 и vpn3)", "2.0") if v3 else ("2.0", "3.x")
        if prepare:
            go, n = await prepare("3" if v3 else "2", preset, tpl, mode)
        else:
            n = await bot_jobs.shared_read(asyncio.to_thread, layer_client_count, v3)
        who = (f"<b>{n}</b>" if n is not None
               else "<b>не удалось определить</b> — проверь <code>awg-client list</code>")
        if mode:
            what = ("Включить RandomTrailers и DisableCookies. Нужны клиенты 3.1. "
                    "Сервер перестанет отправлять cookie-ответы при нагрузке."
                    if mode == "on" else "Убрать оба поля 3.1. Это создаст новый профиль.")
            weak = ""
        elif preset:
            what = f"Новый профиль: <b>{preset}</b> / {tpl}"
            weak = ("\n⚠️ Пресет <b>{}</b> объявлен без header protection. Слой awg3 "
                    "сохранит выбранные опции 3.1.".format(preset)
                    if v3 and preset in OBF_WEAK_FOR_V3 else "")
        else:
            what = ("Пресет остаётся прежним. Параметры генерируются заново "
                    "(I-пакеты и H-диапазоны).")
            weak = ""
        return await show(
            c,
            f"⚠️ <b>Смена профиля обфускации — слой {ver}</b>\n"
            f"{what}{weak}\n\n"
            f"Параметры обфускации обязаны совпадать на сервере и у клиента, "
            f"поэтому <b>все выданные конфиги слоя {ver} перестанут работать</b>.\n"
            f"• затронуто людей: {who}\n"
            f"• конфиги пересоздадутся сами, но каждому придётся заново скачать "
            f"свой (Клиенты → имя → Скачать конфиг)\n"
            f"• туннели слоя {ver} на время операции разорвутся\n"
            f"• слой {other} продолжит работать: его профиль не меняется",
            kb([[(btn, go)], back(home)]))

    if d.startswith("reconf:go:") or d.startswith("reconf3:go:") \
            or d.startswith("obf:regen:go") or d in ("obf:31:go:on", "obf:31:go:omit"):
        mode = d.split(":")[-1] if d.startswith("obf:31:go:") else ""
        if mode:
            v3, preset, tpl = True, "", ""
        elif d.startswith("obf:regen:go"):
            v3, preset, tpl = d.endswith(":3"), "", ""
        else:
            p, _, preset, tpl = d.split(":", 3)
            v3 = p == "reconf3"
        ver = "awg3" if v3 else "2.0"
        # Операция долгая: смена профиля перезапускает интерфейсы, а regen-all
        # на сотне клиентов идёт минутами. В обработчике callback её держать
        # нельзя — Telegram оборвёт запрос, а бот всё это время глухой.
        # Юнит заодно служит замком: второй админ получит отказ, а не гонку.
        unit = "awg-obf-reconf"
        logf = f"{log_dir}/awg-obf-reconf.log"
        rc, _, err = await asyncio.to_thread(start_bg_unit, unit, obf_apply_cmd(v3, preset, tpl, mode), logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err[:400])}", kb([back("component:3" if v3 else "component:2")]))
        title = (f"🛠 <b>Меняю профиль {ver} на {preset}/{tpl}…</b>" if preset
                 else f"🎲 <b>Перевыпускаю сигнатуры слоя {ver}…</b>")
        await watch_unit(c, unit, logf, title, "", back_cb="component:3" if v3 else "component:2")
        bot_jobs.invalidate_reads()
        tail, outcome = await asyncio.gather(asyncio.to_thread(log_tail, logf), asyncio.to_thread(obf_result))
        return await show(c, f"🛠 <b>Слой {ver}</b>\n"
                          f"<pre>{html.escape(tail)}</pre>\n\n"
                          f"{obf_result_note(outcome, ver, logf)}",
                          kb([back("component:3" if v3 else "component:2")]), stamp=True)

    if d.startswith("parallel31:"):
        if not has_parallel31():
            return await show(c, "Отдельный слой 3.1 не установлен", kb([back("component:list")]))
        action = d.split(":", 1)[1]
        if action == "show":
            profile = await current("31")
            rows = [[(p, "parallel31:ask:" + p)] for p in OBF_PRESETS]
            rows.append([("Обновить сигнатуры", "parallel31:ask:keep")])
            rows.append(back("component:list"))
            return await show(c, f"<b>Отдельный слой 3.1</b>\n{await preset_label('31')}\n<code>" +
                              html.escape(profile[:3300]) + "</code>\nВыберите новый пресет", kb(rows))
        step, _, preset = action.partition(":")
        if preset not in (*OBF_PRESETS, "keep"):
            return
        if step == "ask":
            go = "parallel31:go:" + preset
            if prepare:
                go, _ = await prepare("31", "" if preset == "keep" else preset, "", "")
            return await show(c, "Изменится только отдельный профиль 3.1. "
                              "Всем его клиентам нужно будет заново импортировать конфиги.",
                              kb([[("Да, сменить профиль 3.1", go)],
                                  back("parallel31:show")]))
        if step != "go":
            return
        cmd = obf_apply_cmd(True, "" if preset == "keep" else preset, parallel=True)
        logf = f"{log_dir}/awg-obf-reconf.log"
        rc, _, err = await asyncio.to_thread(start_bg_unit, "awg-obf-reconf", cmd, logf)
        if rc:
            return await show(c, html.escape(err[:400]), kb([back("parallel31:show")]))
        await watch_unit(c, "awg-obf-reconf", logf, "Обновляю отдельный профиль 3.1", "", back_cb="parallel31:show")
        bot_jobs.invalidate_reads()
        outcome = await asyncio.to_thread(obf_result)
        return await show(c, obf_result_note(outcome, "3.1", logf), kb([back("parallel31:show")]))

    if d == "obf:menu":
        # у слоёв 2.0 и 3.0 отдельные профили (obfuscation.env / obfuscation3.env):
        # разные интерфейсы, разные датапасы. Если стоят оба — показываем оба ряда.
        _l2, _l3 = layers_available()
        # «Сменить» раньше вело на obf:regen, который пресет НЕ меняет — он
        # лишь перевыпускает сигнатуры внутри прежнего пресета. Смена пресета
        # жила в меню обновлений, где её никто не искал.
        rows = []
        if _l2:
            rows.append([("👁 Показать 2.0", "obf:show"), ("🎲 Новые сигнатуры 2.0", "obf:regen")]
                        if _l3 else [("👁 Показать", "obf:show"),
                                     ("🎲 Новые сигнатуры", "obf:regen")])
        if has_parallel31():
            rows.append([("Отдельный профиль 3.1", "parallel31:show")])
        if _l3:
            if primary_version() == "3.0" and not has_parallel31():
                rows.append([("Перевести действующий 3.0 на 3.1 с заменой конфигов", "obf:31:on")])
            rows.append([("👁 Показать awg3", "obf:show:3"),
                         ("🎲 Новые сигнатуры awg3", "obf:regen:3")])
        rows.append([("🛠 Сменить пресет", "reconf:preset")])
        rows.append(back())
        return await show(c, "🛡 Обфускация:", kb(rows))
    if d in ("obf:show", "obf:show:3"):
        v3 = d.endswith(":3")
        profile = await current("3" if v3 else "2")
        head = f"🛡 <b>AmneziaWG {primary_version()}</b>\n" if v3 else ""
        return await show(c, f"{head}<code>{html.escape(profile[:3500])}</code>",
                          kb([back("component:3" if v3 else "component:2")]))
