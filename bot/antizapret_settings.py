"""Telegram controls for the stock AntiZapret settings."""
import asyncio
import html
from pathlib import Path
import threading

from bot_keyboard import back, kb


CONFIG = Path("/root/antizapret/config")
TITLES = {"include-hosts": "домены В туннель",
          "exclude-hosts": "домены МИМО туннеля",
          "include-ips": "IP/подсети В туннель"}
_locks = {name: threading.Lock() for name in TITLES}


def preview(which):
    with _locks[which]:
        try:
            with (CONFIG / (which + ".txt")).open(encoding="utf-8") as src:
                return src.read(1501).strip()
        except FileNotFoundError:
            return ""


def update(which, text):
    # Serialize read-modify-write for this file, including a concurrent clear.
    with _locks[which]:
        path = CONFIG / (which + ".txt")
        if text is None:
            path.write_text("", encoding="utf-8")
            return
        try:
            existing = path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            existing = []
        added, removed = 0, 0
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith("-"):
                tgt = line[1:].strip()
                if tgt in existing:
                    existing = [x for x in existing if x != tgt]
                    removed += 1
            elif line not in existing:
                existing.append(line)
                added += 1
        path.write_text("\n".join(existing) + ("\n" if existing else ""), encoding="utf-8")
        return added, removed


async def input_lines(m, state, *, edits, header, main_menu):
    which = edits.pop(m.chat.id, None)
    await state.clear()
    if which not in TITLES:
        return await m.answer(header(), parse_mode="HTML", reply_markup=main_menu())
    try:
        added, removed = await asyncio.to_thread(update, which, m.text)
    except (OSError, UnicodeError) as exc:
        return await m.answer(f"❌ Не удалось записать: {exc}", reply_markup=kb([back("azcfg:menu")]))
    await m.answer(f"✅ <b>{which}.txt</b>: добавлено {added}, удалено {removed}.\n"
                   "Чтобы применить — «📋 Обновить списки».",
                   parse_mode="HTML",
                   reply_markup=kb([[("📋 Обновить списки", "azcfg:doall")],
                                    [("⚙️ К настройкам", "azcfg:menu")]]))


async def menu(c, state, d, *, edits, input_state, has_openvpn, show, start_bg_unit, watch_unit, log_dir):
    edits.pop(c.from_user.id, None)
    await state.clear()
    if d.startswith(("azcfg:edit:", "azcfg:clear:", "azcfg:add:")):
        which = d.split(":", 2)[2]
        if which not in TITLES:
            return await show(c, "Откройте настройки заново.", kb([back("azcfg:menu")]))
    if d == "azcfg:menu":
        rows = [
            [("📝 include-hosts (в туннель)", "azcfg:edit:include-hosts")],
            [("📝 exclude-hosts (мимо туннеля)", "azcfg:edit:exclude-hosts")],
            [("📝 include-ips (IP в туннель)", "azcfg:edit:include-ips")],
            [("📋 Обновить списки", "azcfg:doall")],
            back("component:list"),
        ]
        note = ("⚙️ <b>Настройки AntiZapret</b>\n"
                "Чтобы применить изменения, выберите «📋 Обновить списки».")
        return await show(c, note, kb(rows))

    if d == "azcfg:openvpn" or d.startswith(("azcfg:patch", "azcfg:dco")):
        if not await asyncio.to_thread(has_openvpn):
            return await show(c, "OpenVPN не установлен.", kb([back("component:list")]))
    if d == "azcfg:openvpn":
        return await show(c, "🔒 <b>Настройки OpenVPN</b>", kb([
            [("🩹 Патч OpenVPN (анти-цензура)", "azcfg:patch")],
            [("⚡ OpenVPN DCO вкл/выкл", "azcfg:dco")],
            back("component:list"),
        ]))

    if d == "azcfg:patch":
        return await show(c, "🩹 <b>Анти-цензурный патч OpenVPN</b> (только UDP)\n"
                          "0) Нет — снять патч\n"
                          "1) Strong — рекомендуется\n"
                          "2) Error-free — если Strong рвёт связь (роутеры MikroTik)",
                          kb([[("0", "azcfg:patchset:0"), ("1", "azcfg:patchset:1"),
                               ("2", "azcfg:patchset:2")], back("azcfg:openvpn")]))
    if d in ("azcfg:patchset:0", "azcfg:patchset:1", "azcfg:patchset:2"):
        val = d.split(":")[2]
        logf = f"{log_dir}/az-patch-openvpn.log"
        rc, _, err = await asyncio.to_thread(start_bg_unit, "az-patch-openvpn",
                                   ["bash", "/root/antizapret/patch-openvpn.sh", val], logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err)[:300]}", kb([back("azcfg:openvpn")]))
        return await watch_unit(c, "az-patch-openvpn", logf,
                                f"🩹 <b>Патч OpenVPN → {val}…</b>",
                                "✅ Готово (клиентам может понадобиться переподключение).",
                                back_cb="azcfg:openvpn")

    if d == "azcfg:dco":
        return await show(c, "⚡ <b>OpenVPN DCO</b> (Data Channel Offload, ускорение)\n"
                          "Требуется OpenVPN 2.7.",
                          kb([[("Включить", "azcfg:dcoset:y"),
                               ("Выключить", "azcfg:dcoset:n")], back("azcfg:openvpn")]))
    if d in ("azcfg:dcoset:y", "azcfg:dcoset:n"):
        val = d.split(":")[2]
        logf = f"{log_dir}/az-dco.log"
        rc, _, err = await asyncio.to_thread(start_bg_unit, "az-dco",
                                   ["bash", "/root/antizapret/openvpn-dco.sh", val], logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err)[:300]}", kb([back("azcfg:openvpn")]))
        return await watch_unit(c, "az-dco", logf,
                                f"⚡ <b>DCO → {'вкл' if val=='y' else 'выкл'}…</b>",
                                "✅ Готово.", back_cb="azcfg:openvpn")

    if d.startswith("azcfg:edit:"):
        try:
            cur = await asyncio.to_thread(preview, which)
        except (OSError, UnicodeError) as exc:
            return await show(c, html.escape(str(exc)), kb([back("azcfg:menu")]))
        shown = cur if cur else "(пусто)"
        if len(shown) > 1500:
            shown = shown[:1500] + "\n…(первые 1500 символов)"
        return await show(c, f"📝 <b>{which}.txt</b> — {TITLES[which]}\n\n"
                          f"<pre>{html.escape(shown)}</pre>\n\n"
                          "После правок нужно «📋 Обновить списки».",
                          kb([[("➕ Добавить строки", f"azcfg:add:{which}")],
                              [("🗑 Очистить файл", f"azcfg:clear:{which}")],
                              back("azcfg:menu")]))

    if d.startswith("azcfg:add:"):
        edits[c.from_user.id] = which
        await state.set_state(input_state)
        return await show(c, f"✏️ Пришли строки для добавления в <b>{which}.txt</b> "
                          "(каждая с новой строки). Строка вида «-значение» — удалить её.",
                          kb([back("azcfg:menu")]))

    if d.startswith("azcfg:clear:"):
        try:
            await asyncio.to_thread(update, which, None)
        except OSError as e:
            return await show(c, f"❌ {html.escape(str(e))}", kb([back("azcfg:menu")]))
        return await show(c, f"🗑 <b>{which}.txt</b> очищен.\n"
                          "Применится после «📋 Обновить списки».",
                          kb([[("📋 Обновить списки сейчас", "azcfg:doall")],
                              back("azcfg:menu")]))
