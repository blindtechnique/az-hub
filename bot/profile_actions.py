"""Profile actions for existing Telegram keyboards and shared creation commands."""
import asyncio
import json
import html
import logging
import secrets
import subprocess
import time

from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
import bot_jobs
from bot_keyboard import back, kb
from message_format import heading
from profile_files import CLIENT_PRESETS, preset_note


TERMS = {"1h": "1 час", "6h": "6 часов", "1d": "1 день", "7d": "7 дней", "30d": "30 дней"}


def is_creation(data):
    return data in {"awg:menu", "vanilla:add", "ovpn:menu", "temp:menu"} or data.startswith(
        ("awgver:", "awgsvc:", "tempad:", "awgpreset:", "ovpndays:", "temptype:", "tempod:"))


async def select(c, state, d, *, services, ask_name, show, layers_available, primary_version,
                 has_parallel31, has_awg_layer, has_openvpn):
    if d == "awg:menu":
        _l2, _l3 = layers_available()
        if has_parallel31():
            rows = [[(title, "awgver:" + key)] for key, title, enabled in
                    (("2", "AmneziaWG 2.0", _l2), ("3", "AmneziaWG " + primary_version(), _l3),
                     ("31", "AmneziaWG 3.1", True)) if enabled]
            return await show(c, "Выберите профиль", kb(rows + [back("clients:menu")]))
        if _l3 and _l2:
            return await show(c, "Выберите версию, которую поддерживает устройство",
                              kb([[("AmneziaWG 2.0", "awgver:2")],
                                  [(f"AmneziaWG {primary_version()}", "awgver:3")],
                                  back("clients:menu")]))
        suff = "3" if (_l3 and not _l2) else ""
        return await show(c, heading("🛡", "AmneziaWG", "Режим подключения"), kb([
            [("🌐 AntiZapret (split)", f"awgsvc:antizapret{suff}")],
            [("🔒 Полный VPN", f"awgsvc:vpn{suff}")], back("clients:menu")]))

    if d.startswith("awgver:"):
        key = d.split(":", 1)[1]
        if key not in ("2", "3", "31") or (key == "31" and not has_parallel31()):
            return
        suff = "" if key == "2" else key
        ver = {"2": "2.0", "3": primary_version(), "31": "3.1"}[key]
        return await show(c, heading("🛡", f"AmneziaWG {ver}", "Режим подключения"), kb([
            [("🌐 AntiZapret (split)", f"awgsvc:antizapret{suff}")],
            [("🔒 Полный VPN", f"awgsvc:vpn{suff}")], back("awg:menu")]))
    if d.startswith(("awgsvc:", "tempad:", "awgpreset:")):
        parts = d.split(":")
        if len(parts) != {"awgsvc": 2, "tempad": 3, "awgpreset": 4}[parts[0]]:
            return
        svc = parts[1]
        ttl = parts[2] if len(parts) >= 3 else ""
        if svc not in services or (ttl and ttl not in TERMS):
            return
        if parts[0] == "tempad" and not ttl:
            return
        legacy = svc.endswith("3") and primary_version() == "3.0"
        if parts[0] != "awgpreset" and not legacy:
            await state.clear()
            prefix = f"awgpreset:{svc}:{ttl}:"
            previous = "temptype:" + svc if ttl else "awg:menu"
            return await show(c, heading("🛡", services[svc], TERMS.get(ttl, "")) +
                              "\n\nВыберите маскировку нового клиента. "
                              "Начните со стандартного варианта. Если связь нестабильна, попробуйте другой. "
                              "Варианты меняют начало подключения. Имитация DNS сохраняет ваш DNS-сервер. Настройки других клиентов не изменятся.",
                              kb([[("Стандартный", prefix + "default")],
                                  *[[(label, prefix + key)] for key, label in CLIENT_PRESETS.items()],
                                  back(previous)]))
        preset = parts[3] if parts[0] == "awgpreset" else "default"
        if preset != "default" and (legacy or preset not in CLIENT_PRESETS):
            return
        return await ask_name(c, state, kind="temp_awg" if ttl else "awg", svc=svc, ttl=ttl, preset=preset)

    if d == "vanilla:add":
        return await ask_name(c, state, kind="vanilla")

    if d == "ovpn:menu":
        return await show(c, heading("📄", "OpenVPN", "Срок сертификата"), kb([
            [("1 год", "ovpndays:365"), ("3 года", "ovpndays:1095")],
            [("10 лет", "ovpndays:3650")], back("clients:menu")]))
    if d.startswith(("ovpndays:", "tempod:")):
        op, _, days = d.partition(":")
        temporary = op == "tempod"
        if days not in (("1", "7", "30") if temporary else ("365", "1095", "3650")):
            return
        return await ask_name(c, state, kind="temp_ovpn" if temporary else "ovpn", days=days)

    if d == "temp:menu":
        rows = []
        if has_awg_layer():
            _l2, _l3 = layers_available()
            if has_parallel31():
                rows.extend([[(services[svc], "temptype:" + svc)] for svc in ("antizapret31", "vpn31")])
            # подпись версии добавляем только когда слоёв два — иначе лишний шум
            v2 = " 2.0" if _l3 and _l2 else ""
            if _l2:
                rows.append([(f"🌐 AWG{v2} AntiZapret", "temptype:antizapret")])
                rows.append([(f"🔒 AWG{v2} Полный VPN", "temptype:vpn")])
            if _l3:
                rows.append([(f"🌐³ AWG {primary_version()} AntiZapret", "temptype:antizapret3")])
                rows.append([(f"🔒³ AWG {primary_version()} Полный VPN", "temptype:vpn3")])
        if has_openvpn():
            rows.append([("📄 OpenVPN", "temptype:ovpn")])
        rows.append(back("clients:menu"))
        return await show(c, heading("⏳", "Временный клиент"), kb(rows))
    if d.startswith("temptype:"):
        t = d.split(":", 1)[1]
        if t == "ovpn":
            return await show(c, heading("📄", "OpenVPN", "Срок сертификата"), kb([
                [("1 день", "tempod:1"), ("7 дней", "tempod:7")],
                [("30 дней", "tempod:30")], back("clients:menu")]))
        if t not in services:
            return
        return await show(c, heading("⏳", "Срок до удаления", services[t]), kb([
            [("1 час", f"tempad:{t}:1h"), ("6 часов", f"tempad:{t}:6h")],
            [("1 день", f"tempad:{t}:1d"), ("7 дней", f"tempad:{t}:7d")],
            [("30 дней", f"tempad:{t}:30d")], back("clients:menu")]))


async def create(name, svc, preset, duration, *, run, stock, client_sh, services):
    if svc == "vanilla":
        result = await asyncio.to_thread(stock, ["4", name])
    elif svc == "ovpn":
        result = await asyncio.to_thread(stock, ["1", name, duration])
    else:
        if svc not in services:
            raise ValueError("Неизвестный профиль")
        args = [client_sh, "add", name, svc]
        if duration:
            args.extend(["--ttl", duration])
        if preset in CLIENT_PRESETS:
            args.extend(["--client-preset", preset])
        result = await asyncio.to_thread(run, args)
    bot_jobs.invalidate_reads()
    return result


async def enter_name(m, state, *, bot, is_admin, name_re, services, create_profile, send_profile,
                     client_notice, after_creation, main_menu, menu_header):
    if not is_admin(m.chat.id):
        return
    name = m.text.strip()
    if not name_re.fullmatch(name):
        return await m.answer("Введите от 1 до 32 символов. Подойдут латинские буквы, цифры, дефис и подчёркивание.")
    data = await state.get_data()
    await state.clear()
    mid = data.get("_mid")
    logger = logging.getLogger(__name__)
    try:
        await m.delete()                     # убрать введённое имя — меньше сообщений
    except (TelegramAPIError, OSError):
        logger.debug("Telegram не подтвердил удаление сообщения с именем")
    except Exception as exc:
        logger.warning("Ошибка удаления сообщения с именем (%s)", type(exc).__name__)

    async def upd(text, markup=None):        # редактируем исходное сообщение диалога
        if mid:
            try:
                return await bot.edit_message_text(text, m.chat.id, mid,
                                                   parse_mode="HTML", reply_markup=markup)
            except TelegramBadRequest as exc:
                if "message is not modified" in str(exc).lower():
                    return
                logger.debug("Исходное сообщение диалога нельзя изменить")
            except (TelegramAPIError, OSError):
                logger.debug("Telegram не подтвердил изменение сообщения диалога")
            except Exception as exc:
                logger.warning("Ошибка изменения сообщения диалога (%s)", type(exc).__name__)
        if is_admin(m.chat.id):
            await m.answer(text, parse_mode="HTML", reply_markup=markup)

    kind = data.get("kind")
    duration, preset = "", "default"
    if kind in ("awg", "temp_awg"):
        svc = data["svc"]
        duration = data.get("ttl") or ""
        preset = data.get("preset", "default")
        title = services[svc] + preset_note(preset)
        if duration:
            title += " · удалится через " + TERMS[duration]
    elif kind == "vanilla":
        svc, title = "vanilla", "WireGuard / AWG 1.5 · оба режима"
    elif kind in ("ovpn", "temp_ovpn"):
        svc, duration = "ovpn", data["days"]
        title = f"OpenVPN · сертификат на {duration} дн."
    else:
        return
    await upd(heading("⏳", name, "Создаю профиль"))
    if not is_admin(m.chat.id):
        return
    rc, out, err = await create_profile(name, svc, preset, duration)
    if not is_admin(m.chat.id):
        return
    if rc:
        return await upd("❌ " + html.escape((err or out)[:900]), main_menu(m.chat.id))
    await client_notice(m, "created", name, service=svc)
    if not is_admin(m.chat.id):
        return
    if await send_profile(m.chat.id, svc, name) is False:
        return await upd("Клиент создан, но выдача файлов не завершена. Повторите скачивание.", main_menu(m.chat.id))
    await upd(heading("✅", name, title) + "\nПрофиль создан")
    await m.answer(menu_header(), parse_mode="HTML", reply_markup=await after_creation(name, svc, m.chat.id))


async def isolated_delete(c, state, d, *, show, hub_call, private_admin, client_notice, services):
    """Keep the secret service ticket in private FSM storage, never callback_data."""
    data = await state.get_data()
    pending = data.get("profile_delete")
    nav = kb([back("clients:menu")])
    if not private_admin(c):
        return
    if d.startswith(("cldel:", "vl:delete:")):
        svc, _, name = d.removeprefix("cldel:").partition(":")
        if d.startswith("vl:delete:"):
            svc, name = "vless", d.removeprefix("vl:delete:")
        arg = json.dumps([name, svc])
        try:
            plan = await hub_call("profile-delete", "", arg)
        except ValueError as exc:
            return await show(c, html.escape(str(exc)) + " Удаление отменено.", nav)
        if not private_admin(c):
            return
        token = "clconfirm:" + secrets.token_hex(8)
        await state.clear()
        # Carry only navigation for this message. Never reuse a previous operation or ticket.
        route = data.get("vl_profile" if svc == "vless" else "profile_back") or {}
        target = "vl:user:" + name if svc == "vless" else "clients:menu"
        extra = {}
        message = getattr(c.message, "message_id", None)
        if message and route.get("message") == message and route.get("name") == name:
            if svc == "vless":
                extra["vl_profile"] = route
            elif route.get("service") == svc:
                target = route["target"]
        await state.update_data(profile_delete=(token, time.monotonic()+120, arg, plan["confirm"]), **extra)
        title = {"vanilla":"WireGuard / AWG 1.5 · оба режима", "ovpn":"OpenVPN",
                 "vless":"VLESS · оба режима"}.get(svc, services.get(svc, svc))
        return await show(c, heading("🗑", name, title) + "\n\nУдалить доступ?",
                          kb([[("Удалить в течение 2 минут", token)], back(target)]))
    if not pending or pending[0] != d or pending[1] <= time.monotonic() or len(pending) != 4:
        return await show(c, "Подтверждение устарело.", nav)
    await state.clear()
    arg, ticket = pending[2:]
    name, svc = json.loads(arg)
    try:
        result = await hub_call("profile-delete", "", arg, ticket)
    except ValueError:
        return await show(c, "Удаление не подтверждено. Проверьте карточку перед повтором.", nav)
    if private_admin(c):
        await client_notice(c, "deleted", name, result["id"], "VLESS" if svc == "vless" else svc)
        return await show(c, heading("🗑", name, "Профиль удалён"),
                          kb([[("⬅️ К списку", "clients:list")], back()]))


async def delete(c, state, d, *, private_admin, main_menu, show, hub_script, hub_call,
                 services, name_re, stock, run, client_sh, client_notice):
    if not private_admin(c):
        return
    pending = (await state.get_data()).get("profile_delete")
    if d.startswith("cldel:"):
        svc, _, name = d.removeprefix("cldel:").partition(":")
        if (svc not in services and svc not in ("vanilla", "ovpn")) or not name_re.fullmatch(name):
            return await show(c, "Откройте профиль заново.", main_menu(c.message.chat.id))
    elif pending and pending[0] == d and pending[1] > time.monotonic():
        svc, name = pending[2:4]
    else:
        return await show(c, "Подтверждение устарело.", main_menu(c.message.chat.id))
    # Consume only the selected confirmation, before waiting for a registry read.
    await state.clear()
    refs = []
    cards = []
    if hub_script().is_file():
        try:
            cards = (await hub_call("list"))["clients"]
            refs = sorted(r["ref"] for card in cards for r in card["profiles"]
                          if r["service"] == svc and r["name"] == name and r.get("certificate_record", "V") == "V")
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            return await show(c, "Не удалось сверить профиль. Удаление отменено.", main_menu(c.message.chat.id))
        if not refs or (len(refs) > 1 and svc != "vanilla"):
            return await show(c, "Проверьте профиль в CLI. Удаление отменено.", main_menu(c.message.chat.id))
    if not private_admin(c):
        return
    if d.startswith("cldel:"):
        token = "clconfirm:" + secrets.token_hex(8)
        await state.update_data(profile_delete=(token, time.monotonic()+120, svc, name, refs))
        title = {"vanilla": "WireGuard / AWG 1.5 · оба режима", "ovpn": "OpenVPN"}.get(svc, services.get(svc, svc))
        return await show(c, heading("🗑", name, title) + "\n\nУдалить доступ?",
                          kb([[("Удалить в течение 2 минут", token)], back("clients:menu")]))
    if pending[1] <= time.monotonic():
        return await show(c, "Подтверждение устарело.", main_menu(c.message.chat.id))
    if pending[4] != refs:
        return await show(c, "Профиль изменился. Удаление отменено.", main_menu(c.message.chat.id))
    if svc == "ovpn":
        rc, out, err = await asyncio.to_thread(stock, ["2", name], timeout=120)
    elif svc == "vanilla":
        rc, out, err = await asyncio.to_thread(stock, ["5", name], timeout=120)
    else:
        rc, out, err = await asyncio.to_thread(run, [client_sh, "del", name, svc])
    bot_jobs.invalidate_reads()
    if not private_admin(c):
        return
    if rc == 0:
        keys = [card["id"] for card in cards if any(
            p["ref"] in refs for p in card["profiles"])] if refs else []
        await client_notice(c, "deleted", name, keys[0] if len(keys) == 1 else "", svc)
    txt = (heading("🗑", name, "Профиль удалён") if rc == 0
           else f"❌ {html.escape((err or out)[:500])}")
    return await show(c, txt, kb([[("⬅️ К списку", "clients:list")], back()]))
