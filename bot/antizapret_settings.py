"""Telegram controls for the stock AntiZapret settings."""
import asyncio
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import html
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path
import threading



CONFIG = Path("/root/antizapret/config")
TITLES = {"include-hosts": "домены В туннель",
          "exclude-hosts": "домены МИМО туннеля",
          "include-ips": "IP/подсети В туннель",
          "include-warp-hosts": "домены через WARP",
          "exclude-warp-hosts": "исключения из WARP"}
WARP_LISTS = {"include-warp-hosts", "exclude-warp-hosts"}
_locks = {name: threading.Lock() for name in TITLES}


@dataclass(frozen=True)
class Clear:
    which: str
    digest: bytes | str
    nonce: str
    expires: float


@contextmanager
def writing(which):
    with _locks[which]:
        fd = os.open(CONFIG, os.O_DIRECTORY | os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)


def list_path(which):
    if which not in TITLES:
        raise ValueError
    path = CONFIG / (which + ".txt")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return path
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise OSError("Проверьте тип файла списка.")
    return path


def snapshot(which):
    with _locks[which]:
        path = list_path(which)
        data = path.read_bytes()
        return hashlib.sha256(data).digest(), len(data.splitlines())


def replace_list(path, data, allowed):
    try:
        info = path.lstat()
    except FileNotFoundError:
        info = None
    if info and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise OSError("Проверьте тип файла списка.")
    with tempfile.NamedTemporaryFile(dir=CONFIG, prefix=".az-list-", delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.flush()
            if info:
                os.fchown(tmp.fileno(), info.st_uid, info.st_gid)
                os.fchmod(tmp.fileno(), info.st_mode & 0o777)
            os.fsync(tmp.fileno())
            if not allowed():
                raise PermissionError("Подтверждение устарело или доступ отозван.")
            os.replace(name, path)
        finally:
            name.unlink(missing_ok=True)


def clear(request, is_admin, uid):
    with writing(request.which):
        path = list_path(request.which)

        def allowed():
            return (hashlib.sha256(path.read_bytes()).digest() == request.digest
                    and time.monotonic() < request.expires and is_admin(uid))

        replace_list(path, b"", allowed)


def preview(which):
    with _locks[which]:
        try:
            with list_path(which).open(encoding="utf-8") as src:
                return src.read(1501).strip()
        except FileNotFoundError:
            return ""


def normalize(which, text):
    if which not in WARP_LISTS:
        return text
    lines = []
    for raw in text.splitlines():
        value = raw.strip()
        if not value:
            continue
        if value.startswith("-"):
            # Keep exact spelling for removals from hand-edited files.
            lines.append(value)
            continue
        if which == "include-warp-hosts" and value == ".":
            lines.append(value)
            continue
        domain = value.removesuffix(".").encode("idna").decode().lower()
        if len(domain) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                                        for s in domain.split(".")):
            raise ValueError("Укажите домен без протокола и пути.")
        lines.append(domain)
    return "\n".join(lines)


def update(which, text, allowed):
    text = normalize(which, text)
    # Serialize read-modify-write for this file, including a concurrent clear.
    with writing(which):
        path = list_path(which)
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
        replace_list(path, "".join(line + "\n" for line in existing).encode(), allowed)
        return added, removed


async def input_lines(m, state, *, edits, header, main_menu, is_admin, remote=None):
    from bot_keyboard import back, kb
    which = edits.pop(m.chat.id, None)
    await state.clear()
    if which not in TITLES:
        return await m.answer(header(), parse_mode="HTML", reply_markup=main_menu())
    try:
        text = normalize(which, m.text)
    except ValueError:
        return await m.answer("Проверьте домены. Введите по одному в строке, без протокола и пути.",
                              reply_markup=kb([back(f"azcfg:edit:{which}")]))
    try:
        if remote:
            result = await remote("edit", [which, text])
            added, removed = result["added"], result["removed"]
        else:
            added, removed = await asyncio.to_thread(update, which, text, lambda: is_admin(m.chat.id))
    except (OSError, UnicodeError) as exc:
        return await m.answer(f"❌ Не удалось записать: {exc}", reply_markup=kb([back("azcfg:menu")]))
    await m.answer(f"✅ <b>{which}.txt</b>: добавлено {added}, удалено {removed}.\n"
                   "Чтобы применить — «📋 Обновить списки».",
                   parse_mode="HTML",
                   reply_markup=kb([[("📋 Обновить списки", "azcfg:doall")],
                                    [("⚙️ К настройкам", "azcfg:menu")]]))


async def openvpn_status(remote=None, local=None):
    unavailable = "Состояние OpenVPN не подтверждено.", False
    try:
        if remote:
            result = await remote("openvpn-status")
        elif local:
            result = await asyncio.to_thread(local)
        else:
            return unavailable
        if not isinstance(result, dict) or not isinstance(result.get("text"), str):
            return unavailable
        return html.escape(result["text"].strip()[:600]) or unavailable[0], result.get("calls_guard") is True
    except (OSError, ValueError, KeyError):
        return unavailable


async def menu(c, state, d, *, edits, input_state, has_openvpn, show, start_bg_unit, watch_unit, log_dir, is_admin,
               remote=None, warp=None, local_status=None):
    from bot_keyboard import back, kb
    uid = c.from_user.id
    request = edits.pop(uid, None)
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
            [("📝 Домены через WARP", "azcfg:edit:include-warp-hosts")],
            [("📝 Исключения из WARP", "azcfg:edit:exclude-warp-hosts")],
            [("📋 Обновить списки", "azcfg:doall")],
            back("component:list"),
        ]
        note = ("⚙️ <b>Настройки AntiZapret</b>\n"
                "Чтобы применить изменения, выберите «📋 Обновить списки».")
        if warp:
            if warp.get("protected"):
                note += "\nЗащита загрузки списков включена."
            else:
                note += "\nДля защиты списков откройте «Обновление → Обновление AntiZapret»."
            value = warp.get("reconnect")
            if value in ("y", "n"):
                mode, target = ("вкл.", "n") if value == "y" else ("выкл.", "y")
                rows.insert(-2, [(f"🔄 Переподключение WARP · {mode}", "azcfg:warp:" + target)])
                if value == "y":
                    note += "\nПри пересборке WARP переподключится. Возможен короткий перерыв связи."
        return await show(c, note, kb(rows))

    if d == "azcfg:openvpn" or d.startswith(("azcfg:patch", "azcfg:dco")):
        if not await asyncio.to_thread(has_openvpn):
            return await show(c, "OpenVPN не установлен.", kb([back("component:list")]))
    if d in ("azcfg:openvpn", "azcfg:patch", "azcfg:dco") or d.startswith("azcfg:dcoset:"):
        current, managed = await openvpn_status(remote, local_status)
        if managed and d.startswith("azcfg:dco"):
            return await show(c, "⚡ <b>OpenVPN DCO</b>\n\n" + current, kb([back("azcfg:openvpn")]))
    if d == "azcfg:openvpn":
        rows = [[("🩹 Патч OpenVPN (анти-цензура)", "azcfg:patch")]]
        if not managed:
            rows.append([("⚡ Ускорение DCO", "azcfg:dco")])
        return await show(c, "🔒 <b>Настройки OpenVPN</b>\n\n" + current, kb(rows + [back("component:list")]))

    if d == "azcfg:patch":
        return await show(c, "🩹 <b>Анти-цензурный патч OpenVPN</b> (только UDP)\n"
                          f"\n{current}\n\n"
                          "Если со Strong связь обрывается, попробуйте Error-Free. "
                          "Смена режима может прервать подключения.",
                          kb([[("Strong", "azcfg:patchset:1"), ("Error-Free", "azcfg:patchset:2")],
                              [("Снять патч", "azcfg:patchset:0")], back("azcfg:openvpn")]))
    if d in ("azcfg:patchset:0", "azcfg:patchset:1", "azcfg:patchset:2"):
        val = d.split(":")[2]
        logf = f"{log_dir}/az-patch-openvpn.log"
        rc, _, err = await asyncio.to_thread(start_bg_unit, "az-patch-openvpn",
                                   ["/usr/bin/python3", "-IB", "/opt/antizapret-awg/az_job_limits.py",
                                    "--openvpn-patch", val], logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err[:300])}", kb([back("azcfg:openvpn")]))
        return await watch_unit(c, "az-patch-openvpn", logf,
                                f"🩹 <b>Патч OpenVPN → {val}…</b>",
                                "✅ Готово (клиентам может понадобиться переподключение).",
                                back_cb="azcfg:openvpn")

    if d == "azcfg:dco":
        return await show(c, "⚡ <b>OpenVPN DCO</b> (Data Channel Offload, ускорение)\n"
                          f"\n{current}\n\nТребуется OpenVPN 2.7 или новее. Смена режима может прервать подключения.",
                          kb([[("Включить", "azcfg:dcoset:y"),
                               ("Выключить", "azcfg:dcoset:n")], back("azcfg:openvpn")]))
    if d in ("azcfg:dcoset:y", "azcfg:dcoset:n"):
        val = d.split(":")[2]
        logf = f"{log_dir}/az-dco.log"
        rc, _, err = await asyncio.to_thread(start_bg_unit, "az-dco",
                                   ["bash", "/root/antizapret/openvpn-dco.sh", val], logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err[:300])}", kb([back("azcfg:openvpn")]))
        return await watch_unit(c, "az-dco", logf,
                                f"⚡ <b>DCO → {'вкл' if val=='y' else 'выкл'}…</b>",
                                "✅ Готово.", back_cb="azcfg:openvpn")

    if d.startswith("azcfg:edit:"):
        try:
            cur = (await remote("read", which))["text"] if remote else await asyncio.to_thread(preview, which)
        except (OSError, UnicodeError) as exc:
            return await show(c, html.escape(str(exc)), kb([back("azcfg:menu")]))
        hint = ("Списки общие для AntiZapret и полного VPN. Действуют при маршрутизации WARP по доменам.\n\n"
                if which in WARP_LISTS else "")
        shown = cur if cur else "(пусто)"
        if len(shown) > 1500:
            shown = shown[:1500] + "\n…(первые 1500 символов)"
        return await show(c, f"📝 <b>{which}.txt</b> — {TITLES[which]}\n\n"
                          f"{hint}<pre>{html.escape(shown)}</pre>\n\n"
                          "После правок нужно «📋 Обновить списки».",
                          kb([[("➕ Добавить строки", f"azcfg:add:{which}")],
                              [("🗑 Очистить файл", f"azcfg:clear:{which}")],
                              back("azcfg:menu")]))

    if d.startswith("azcfg:add:"):
        edits[c.from_user.id] = which
        await state.set_state(input_state)
        note = ""
        if which in WARP_LISTS:
            note = "\nНапример, example.org или -example.org. Поддомены учитываются."
            if which == "include-warp-hosts":
                note += "\nОдна точка в строке направит через WARP все домены, кроме исключений."
        return await show(c, f"✏️ Пришли строки для добавления в <b>{which}.txt</b> "
                          "(каждая с новой строки). Строка вида «-значение» — удалить её." + note,
                          kb([back("azcfg:menu")]))

    if d.startswith("azcfg:clear:"):
        try:
            if remote:
                plan = await remote("clear", which)
                digest, count = plan.get("confirm"), plan["count"]
            else:
                digest, count = await asyncio.to_thread(snapshot, which)
        except FileNotFoundError:
            count = 0
        except OSError as exc:
            return await show(c, html.escape(str(exc)), kb([back("azcfg:menu")]))
        cancel = f"azcfg:edit:{which}"
        if not count:
            return await show(c, "Файл уже пуст.", kb([back(cancel)]))
        if not is_admin(uid):
            return
        nonce = secrets.token_hex(12)
        edits[uid] = Clear(which, digest, nonce, time.monotonic() + 120)
        return await show(c, f"🗑 Очистить <b>{which}.txt</b>?\n"
                          f"Строк в файле · {count}\nВсе строки будут удалены. Подтвердите в течение 2 минут.",
                          kb([[("🗑 Подтвердить очистку", "azcfg:confirm:" + nonce)],
                              [("Отмена", cancel)]]))

    if d.startswith("azcfg:confirm:"):
        if not isinstance(request, Clear) or d != "azcfg:confirm:" + request.nonce:
            return await show(c, "Откройте список и подтвердите очистку заново.", kb([back("azcfg:menu")]))
        which = request.which
        try:
            if remote:
                if time.monotonic() >= request.expires or not is_admin(uid):
                    raise PermissionError
                await remote("clear", which, request.digest)
            else:
                await asyncio.to_thread(clear, request, is_admin, uid)
        except PermissionError:
            return await show(c, "Очистка отменена. Проверьте права и содержимое файла.",
                              kb([back(f"azcfg:edit:{which}")]))
        except OSError as e:
            return await show(c, f"❌ {html.escape(str(e))}", kb([back("azcfg:menu")]))
        return await show(c, f"🗑 <b>{which}.txt</b> очищен.\n"
                          "Применится после «📋 Обновить списки».",
                          kb([[("📋 Обновить списки сейчас", "azcfg:doall")],
                              back("azcfg:menu")]))
