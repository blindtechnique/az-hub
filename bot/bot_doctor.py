"""Telegram reports and navigation for the general Doctor and VLESS Fake IP probe."""
import bot_jobs
import os
import html
import json
from pathlib import Path
import re
import secrets
import time

from bot_keyboard import back, kb
from message_format import heading, utc

DOCTOR = "/usr/local/bin/awg-doctor"
SELFTEST = "/opt/antizapret-awg/awg-selftest.py"


def render_doctor(out: str, err: str = "") -> str:
    """awg-doctor --json → аккуратный экран в стиле остальных.

    Сырой вывод скрипта в чат не годится: там ANSI-раскраска, которая в Telegram
    превращается в мусор вида «[1;32m», и никакой структуры. Поэтому берём JSON
    и рисуем сами — разделы жирным, статусы кружками, итог отдельной строкой.
    """
    try:
        data = json.loads(out)
    except (ValueError, TypeError):
        # скрипт не смог даже стартовать (слой не установлен и т.п.)
        msg = (err or out or "").strip() or "не удалось получить результат"
        return f"🩺 <b>Диагностика</b>\n\n{html.escape(msg[:1500])}"

    if not isinstance(data, dict) or not isinstance(data.get("checks"), list):
        return heading("🩺", "Диагностика") + "\n\nНе удалось прочитать отчёт."
    icon = {"OK": "🟢", "FAIL": "🔴", "WARN": "🟡", "INFO": "ℹ️"}
    lines = []
    counts = dict.fromkeys(("OK", "FAIL", "WARN"), 0)
    for ch in data["checks"]:
        if not isinstance(ch, dict):
            continue
        st, text = str(ch.get("status", "")), str(ch.get("text", ""))
        if st in counts:
            counts[st] += 1
        if st == "SECTION":
            lines.append(("\n" if lines else "") + "<b>" + html.escape(text) + "</b>")
        else:
            lines.append(f"{icon.get(st, '•')} {html.escape(text)}")

    problems = data.get("problems")
    problems = max(counts["FAIL"], problems if type(problems) is int else 0)
    total = sum(counts.values())
    warns = counts["WARN"]
    if problems:
        tail = f"🔴 <b>Проблемы</b> · {problems}" + (f" из {total}" if total >= problems else "")
    elif warns:
        tail = f"🟡 <b>Есть замечания</b> · {warns}"
    elif not total:
        tail = "⚪ Нет активных проверок."
    else:
        tail = f"🟢 <b>Всё в порядке</b> · пройдено проверок {total}"
    return heading("🩺", "Диагностика") + "\n" + tail + "\n\n" + "\n".join(lines)


# Paging must never repeat a deep probe. Keep only recent reports in memory.
_doctor_reports = {}


def doctor_lines(line):
    """Split long escaped diagnostic lines without breaking tags or entities."""
    match = re.fullmatch(r"( *)(?:<(b|i)>(.*)</\2>)", line)
    prefix, suffix = "", ""
    if match:
        indent, tag, line = match.groups()
        prefix, suffix = indent + "<" + tag + ">", "</" + tag + ">"
    while len(line) > 960:
        cut = 960
        amp = line.rfind("&", 950, cut)
        if amp >= 0 and ";" not in line[amp:cut]:
            cut = amp
        yield prefix + line[:cut] + suffix
        line = line[cut:]
    yield prefix + line + suffix


def doctor_pages(body):
    header, _, details = body.partition("\n\n")
    pages, lines, section = [], [], ""
    limit = 12
    for raw in details.splitlines():
        if not raw:
            continue
        heading = raw.startswith("<b>") and raw.endswith("</b>")
        for line in doctor_lines(raw):
            if lines and (len(lines) >= limit - int(heading) or
                          len("\n".join(lines)) + len(line) > 1500):
                pages.append(header + "\n\n" + "\n".join(lines))
                lines = [section] if section and not heading else []
            if heading:
                section = line
            lines.append(line)
    if lines or not pages:
        pages.append(header + "\n\n" + "\n".join(lines))
    return pages


def doctor_view(token, index):
    _, _, pages, rows, stamp = _doctor_reports[token]
    nav = []
    if index:
        nav.append(("◀ Предыдущая", f"doctor:page:{token}:{index-1}"))
    if index + 1 < len(pages):
        nav.append(("Следующая ▶", f"doctor:page:{token}:{index+1}"))
    text = pages[index]
    # The probe can return to this exact report without running a deep check again.
    rows = [[(label, f"vl:probe:{token}:{index}" if action == "vl:probe:report" else action)
             for label, action in row] for row in rows]
    if len(pages) == 1:
        return text + f"\n\n<i>проверено {stamp}</i>", kb(rows)
    text += f"\n\n<i>Страница {index+1} из {len(pages)} · проверено {stamp}</i>"
    return text, kb([nav, *rows])


def doctor_report(chat, body, rows):
    pages = doctor_pages(body)
    stamp = utc(time.time())
    if len(pages) == 1 and not any(action == "vl:probe:report" for row in rows for _, action in row):
        return pages[0] + f"\n\n<i>проверено {stamp}</i>", kb(rows)
    now = time.monotonic()
    for key, report in list(_doctor_reports.items()):
        if report[1] <= now:
            del _doctor_reports[key]
    while len(_doctor_reports) >= 24:
        del _doctor_reports[next(iter(_doctor_reports))]
    token = secrets.token_hex(6)
    _doctor_reports[token] = (chat, now + 900, pages, rows, stamp)
    return doctor_view(token, 0)


async def doctor_turn(c, data, *, show):
    match = re.fullmatch(r"doctor:page:([0-9a-f]{12}):([0-9]{1,6})", data)
    report = _doctor_reports.get(match[1]) if match else None
    if (not report or report[0] != c.message.chat.id or report[1] <= time.monotonic()
            or int(match[2]) >= len(report[2])):
        return await show(c, "Этот отчёт больше недоступен. Запустите проверку заново.",
                          kb([[("🩺 Диагностика", "doctor:run")], back()]))
    return await show(c, *doctor_view(match[1], int(match[2])))


def render_selftest(out: str) -> str:
    """awg-selftest → тот же стиль: файл строкой, замечания под ним."""
    body = []
    for ln in (out or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        if s.startswith("✓"):
            body.append("🟢 " + html.escape(s[1:].strip()))
        elif s.startswith("✗"):
            body.append("🔴 " + html.escape(s[1:].strip()))
        elif s.startswith(("конфигов с проблемами", "проверено")):
            body.append("\n<b>" + html.escape(s) + "</b>")
        else:
            body.append("   <i>" + html.escape(s) + "</i>")
    if not body:
        body = ["клиентских конфигов не найдено"]
    return heading("📄", "Проверка выдаваемых конфигов") + "\n\n" + "\n".join(body)


def available(key, path):
    if os.environ.get("AZ_HUB_BOT_ISOLATED") == "1":
        import registry_reader
        return registry_reader.features().get(key, False)
    return Path(path).is_file()


async def diagnose(run, op, command, timeout=180, domain=""):
    if os.environ.get("AZ_HUB_BOT_ISOLATED") != "1":
        return await bot_jobs.diagnose(run, command, **({} if timeout == 180 else {"timeout": timeout}))
    import bot_admins
    import registry_reader
    actor = bot_admins.request_actor()
    if actor:
        try:
            result = await bot_jobs.diagnose(
                registry_reader.exchange, "/run/az-hub-bot-ipc/doctor.sock",
                dict(actor=actor, op=op, domain=domain), 255)
            if actor == bot_admins.request_actor():
                return 0, result["text"] if op == "selftest" else json.dumps(result), ""
        except (OSError, ValueError, KeyError):
            pass
    return 1, "", "Не удалось получить отчёт. Проверьте права и службу диагностики."


async def overview(c, action, *, run, show, standalone, python, vless_path, target="menu:main"):
    deep = action == "doctor:deep"
    if action == "doctor:selftest":
        await show(c, "🩺 Проверяю выдаваемые конфиги…", kb([back()]))
        _, out, err = await diagnose(run, "selftest", [python, SELFTEST, "--all"], timeout=120)
        body = render_selftest(out or err)
    else:
        await show(c, "🩺 Проверяю связность…" +
                   ("\n<i>глубокая проверка поднимает клиента в namespace, "
                    "это до минуты</i>" if deep else ""), kb([back()]))
        command = [DOCTOR, "--json"]
        if deep:
            command.append("--deep")
        _, out, err = await diagnose(run, "deep" if deep else "run", command, timeout=240)
        body = render_doctor(out, err)
    rows = [[("🔄 Ещё раз", action)]]
    if action != "doctor:deep" and not standalone:
        rows.append([("🔬 Глубокая проверка", "doctor:deep")])
    if action != "doctor:selftest" and not standalone and available("selftest", SELFTEST):
        rows.append([("📄 Проверить конфиги клиентов", "doctor:selftest")])
    if available("vless", vless_path):
        rows.append([("Проверить Fake IP VLESS", "vl:probe:report")])
    rows.append(back(target))
    return await show(c, *doctor_report(c.message.chat.id, body, rows))



async def vless_menu(c, state, op, *, probe_state, run, show, target="vl:menu", report=""):
    if op == "probe":
        await state.set_state(probe_state)
        destination = "vl:doctor"
        if re.fullmatch(r"[0-9a-f]{12}:[0-9]{1,6}", report):
            destination = "doctor:page:" + report
            await state.update_data(probe_back=destination)
        return await show(c, "Введите домен из своего списка AntiZapret. Проверим выдачу Fake IP и соединение по TCP 443.",
                          kb([back(destination)]))
    _, out, err = await diagnose(run, "vless", [DOCTOR, "--vless-only", "--json"])
    rows = [[("Проверить Fake IP", "vl:probe")], back(target)]
    return await show(c, *doctor_report(c.message.chat.id, render_doctor(out, err), rows))


async def probe_input(m, state, *, run):
    domain = m.text.strip().lower()
    data = await state.get_data()
    destination = data.get("probe_back", "vl:doctor") if isinstance(data, dict) else "vl:doctor"
    nav = kb([back(destination)])
    if len(domain) > 253 or not re.fullmatch(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]{0,62}", domain):
        return await m.answer("Введите только домен, например youtube.com", reply_markup=nav)
    await state.clear()
    command = [DOCTOR, "--vless-only", "--json", "--vless-domain", domain]
    _, out, err = await diagnose(run, "probe", command, domain=domain)
    text, nav = doctor_report(m.chat.id, heading("🌐", domain, "TCP 443") + "\n" + render_doctor(out, err),
                              [back(destination)])
    await m.answer(text, parse_mode="HTML", reply_markup=nav)
