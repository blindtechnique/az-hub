"""Telegram delivery of AWG snapshots, stock WireGuard/AWG and OpenVPN profiles."""
import asyncio
from collections.abc import Callable
from dataclasses import dataclass
import glob
import html
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from aiogram.exceptions import TelegramBadRequest
from aiogram.types import FSInputFile

import bot_jobs


def vanilla_file_base(name: str) -> str:
    """Реплика логики FILE_NAME из ванильного client.sh (строки 49-51):
    из ИМЕНИ клиента срезаются префиксы antizapret-/vpn- (последовательно),
    а к имени ФАЙЛА ваниль приклеивает '-(SERVER_HOST)'. Поэтому клиент
    'antizapret-client' лежит в файле 'antizapret-client-(домен)-am.conf'."""
    if name.startswith("antizapret-"):
        name = name[len("antizapret-"):]
    if name.startswith("vpn-"):
        name = name[len("vpn-"):]
    return name


def find_vanilla_file(directory: str, svc: str, name: str, suffix: str):
    """Найти файл стокового клиента: сперва точное имя с '-(хост)', затем без
    суффикса (старые версии ванили). Возвращает путь или None."""
    base = vanilla_file_base(name)
    for pat in (f"{svc}-{base}-(*){suffix}", f"{svc}-{base}{suffix}"):
        found = sorted(glob.glob(os.path.join(directory, svc, pat)))
        if found:
            return found[0]
    return None


def profile_note(path: str) -> str:
    with open(path, encoding="utf-8") as conf:
        fields = {k.strip(): v.strip() for line in conf
                  for k, sep, v in [line.partition("=")] if sep}
    flags = [f"{k}={fields[k]}" for k in ("RandomTrailers", "DisableCookies")
             if fields.get(k) in ("on", "off")]
    if flags:
        return ("\n\nAmneziaWG 3.1 · " + ", ".join(flags) +
                ". Нужен совместимый клиент, например AmneziaVPN 5.0.1.5+.")
    if any(fields.get(k) for k in ("HeaderProtectionKey", "ContentPaddingAddition",
                                    "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
                                    "KeepaliveTimeout", "MaxHandshakeAttempts")):
        return ("\n\nAmneziaVPN 5.0.1.5+ может показать «version 3.1». "
                "В этом профиле RandomTrailers и DisableCookies отсутствуют.")
    return ""


def svc_is_v3(svc: str) -> bool:
    """Слой 3.0: у него отдельные сервисы и отдельный профиль обфускации."""
    return svc in ("antizapret3", "vpn3", "antizapret31", "vpn31")


CLIENT_PRESETS = {
    "testa": "Имитация QUIC",
    "testb": "Имитация DNS",
    "testc": "Случайный пакет",
}


def preset_note(preset):
    return " · " + CLIENT_PRESETS[preset] if preset in CLIENT_PRESETS else ""


def endpoint_note(path: str) -> str:
    # The user may have kept older files. Show exactly what this attachment uses.
    with open(path, encoding="utf-8") as conf:
        for line in conf:
            match = re.fullmatch(r"(?i)\s*Endpoint\s*=\s*([a-z0-9._:\[\]-]+:\d+)\s*(?:#.*)?", line.strip())
            if match:
                return "\nEndpoint = " + match[1]
    return ""


def amnezia_qr_parts(uri):
    """AmneziaVPN qrCodeUtils framing, big-endian QDataStream QByteArray."""
    import base64
    import struct
    if not uri.startswith("vpn://"):
        return []
    data = base64.urlsafe_b64decode(uri[6:] + "=" * (-len(uri[6:]) % 4))
    count = (len(data) + 849) // 850
    if not 1 <= count <= 10:
        return []  # Keep the file and URI for very large configurations.
    parts = []
    for index in range(count):
        block = data[index * 850:(index + 1) * 850]
        header = struct.pack(">hBBI", 1984, count, index, len(block))
        parts.append(base64.urlsafe_b64encode(header + block).rstrip(b"=").decode())
    return parts


@dataclass(frozen=True)
class ProfileDelivery:
    bot: object
    run: Callable
    client_sh: Callable
    hub_call: Callable
    hub_script: Callable
    is_admin: Callable
    python: str
    exporter: str
    client_dir: str
    vanilla_dir: str
    ovpn_dir: str
    services: dict | None = None

    async def send_created_files(self, chat, svc, name, files):
        """Send a verified delivery payload using only private temporary files."""
        import base64
        from vless_delivery import qr_png
        for item in files:
            if not self.is_admin(chat):
                return
            mode, fmt = item["mode"], item["fmt"]
            label = {"az":"AntiZapret", "vpn":"Полный VPN"}[mode]
            with tempfile.TemporaryDirectory() as tmp:
                if fmt == "routes":
                    path = Path(tmp, f"az-wg-{name}-mikrotik-routes.txt")
                    path.write_text(item["text"], encoding="ascii")
                    await self.bot.send_document(chat, FSInputFile(path), caption=(
                        f"📡 {name} · MikroTik · маршруты WireGuard AntiZapret\n"
                        "Перед импортом проверьте шлюз, существующие маршруты и пересечения с LAN."))
                    continue
                mobile = bool(item.get("mobile"))
                suffix = ("-keenetic" if item.get("routerWG") else "-keenetic-udp" if item.get("keenetic")
                          else "-mobile" if mobile else "")
                if item.get("vendor"):
                    suffix = "-" + item["vendor"] + ("-udp" if fmt == "ovpn" else "")
                path = Path(tmp, f"{mode}-{name}{suffix}" + (".ovpn" if fmt == "ovpn" else f"-{fmt}.conf"))
                path.write_bytes(item["text"].encode())
                if item.get("vendor"):
                    proto = {"wg": "WireGuard", "ovpn": "OpenVPN UDP"}.get(fmt, "AWG "+item["version"])
                    caption = (f"📡 {name} · {proto} · {label}\n{item['routerName']} · {item['firmware']}"
                               "\nКлюч общий с исходным профилем. Используйте один экземпляр за раз.")
                    await self.bot.send_document(chat, FSInputFile(path), caption=caption)
                    continue
                if item.get("routerWG"):
                    proto = "WireGuard" if fmt == "wg" else "AWG " + item["routerWG"]
                    caption = (f"📡 {name} · {proto} · {label}\nKeenetic / Netcraze · {item['firmware']}"
                               "\nИмпортируйте в WireGuard. Проверьте DNS и маршруты из AllowedIPs."
                               "\nКлюч общий с исходным профилем. Используйте один экземпляр за раз.")
                    await self.bot.send_document(chat, FSInputFile(path), caption=caption)
                    continue
                if fmt in ("wg", "ovpn"):
                    proto = "WireGuard" if fmt == "wg" else "OpenVPN"
                    caption = f"📄 {name} · {proto} · {label}"
                    if item.get("keenetic"):
                        caption += (" · Keenetic / Netcraze UDP\nВключите получение маршрутов. DNS на роутере — 1.1.1.1 и 8.8.8.8."
                                    "\nКлюч общий с исходным профилем. Используйте один экземпляр за раз.")
                    await self.bot.send_document(chat, FSInputFile(path), caption=caption)
                    continue
                qr, vpn = Path(tmp, "profile.png"), Path(tmp, "profile.vpn")
                if item.get("uri"):
                    vpn.write_text(item["uri"], encoding="ascii")
                try:
                    qr.write_bytes(base64.b64decode(item["qr"], validate=True) if item.get("qr") else
                                   await asyncio.to_thread(qr_png, item["text"]))
                except (ImportError, ValueError):
                    pass
                if fmt == "awg":
                    await self.send_snapshot(chat, svc, name, str(path), str(qr), str(vpn),
                                             mobile=mobile, unchanged=item.get("unchanged", False))
                    continue
                await self.bot.send_document(chat, FSInputFile(path), caption=f"📄 {name} · AmneziaWG 1.5 · {label}")
                if qr.exists():
                    await self.bot.send_photo(chat, FSInputFile(qr), caption=f"📱 {name} · {label} · QR для AmneziaWG")
                else:
                    await self.bot.send_message(chat, f"ℹ️ {label} · Для импорта используйте файл .conf.")
                uri = item.get("uri", "")
                for start in range(0, len(uri), 3800):
                    await self.bot.send_message(chat, f"{name} · {label} · AmneziaVPN\n<code>{html.escape(uri[start:start+3800])}</code>",
                                                parse_mode="HTML")

    async def send_awg_files(self, chat: int, svc: str, name: str, *, mobile=False):
        # Use one private snapshot throughout asynchronous delivery. Historical
        # QR paths can be ambiguous even when the original .conf is correct.
        original = Path(self.client_dir) / svc / f"{svc}-{name}-am.conf"
        if not original.is_file() or original.is_symlink():
            await self.bot.send_message(chat, "Конфиг клиента не найден. Обновите список.")
            return False
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, f"{svc}-{name}" + ("-mobile" if mobile else ""))
            conf = base + "-am.conf"
            cmd = [sys.executable, self.exporter, original.as_posix(), "--name", f"{svc}-{name}",
                   "--outdir", tmp, "--snapshot"]
            if mobile:
                cmd.append("--mobile")
            rc, out, _ = await asyncio.to_thread(self.run, cmd)
            if rc or not os.path.isfile(conf) or not os.path.isfile(base + ".vpn"):
                await self.bot.send_message(chat, "Не удалось проверить экспорт. Запустите awg-client repair-exports.")
                return False
            await self.send_snapshot(chat, svc, name, conf, base + ".conf.png", base + ".vpn",
                                     mobile=mobile, unchanged=mobile and "MTU_UNCHANGED" in out)

    async def send_qr_series(self, chat, uri, name):
        try:
            import segno
            parts = amnezia_qr_parts(uri)
        except (ImportError, ValueError):
            return

        def save_part(payload, path):
            segno.make(payload, error="m", micro=False).save(str(path), scale=7, border=4)

        with tempfile.TemporaryDirectory() as tmp:
            for i, part in enumerate(parts, 1):
                image = Path(tmp) / f"amnezia-{i}.png"
                await asyncio.to_thread(save_part, part, image)
                await self.bot.send_photo(chat, FSInputFile(image),
                                     caption=f"{name} · AmneziaVPN · QR {i}/{len(parts)}. Сканируйте по порядку в одном сеансе.")

    async def send_snapshot(self, chat, svc, name, conf, qr, vpn, *, mobile=False, unchanged=False):
        note = ""
        if mobile:
            name += " · Мобильный"
            note = ("\nMTU уже 1280 или ниже. Повторный импорт не нужен." if unchanged else
                    "\nMTU 1280. Ключ общий. Включайте только один из двух профилей.")
        if os.path.exists(conf):
            with open(conf, encoding="utf-8") as stream:
                markers = {line.strip() for line in stream if line.lstrip().startswith("# awg-client-preset")}
                preset = next((preset_note(key) for key in CLIENT_PRESETS
                               if "# awg-client-preset = " + key in markers), " · Стандартный")
            await self.bot.send_document(
                chat, FSInputFile(conf, filename=f"{name}.conf"),
                caption=f"📄 {name} · {(self.services or {}).get(svc, 'AmneziaWG')}" + preset + endpoint_note(conf)
                        + note
                        + (profile_note(conf) if svc_is_v3(svc) else ""))
        # getsize > 0 — страховка от битого нулевого PNG: send_photo на пустом файле
        # роняет хендлер целиком, и пользователь остаётся с «⏳ Создаю…» навсегда.
        native_qr = os.path.exists(qr) and os.path.getsize(qr) > 0
        if native_qr:
            # Telegram may rescale a photo. Keep the original module grid available
            # for dense profiles and fall back to a document if the photo is refused.
            original = os.path.isfile(conf) and os.path.getsize(conf) > 2953
            try:
                await self.bot.send_photo(chat, FSInputFile(qr),
                                     caption=f"📱 {name} · QR для AmneziaWG")
            except TelegramBadRequest:
                original = True
            if original:
                try:
                    await self.bot.send_document(
                        chat, FSInputFile(qr, filename=f"{name}-QR.png"),
                        caption=f"{name} · QR без сжатия. Если фото не читается, откройте этот PNG в полном размере. "
                                "Он содержит приватный ключ, как и файл .conf.")
                except TelegramBadRequest:
                    await self.bot.send_message(chat, "Telegram отклонил PNG. Используйте файл .conf или ссылку.")
        else:
            # Молча пропасть QR не должен: экспортёр теперь не падает на слишком
            # длинном конфиге, а просто не делает картинку — объясняем, что дальше.
            await self.bot.send_message(chat, "Для AmneziaWG импортируйте файл .conf. Одиночный QR создать не удалось.")
        if os.path.exists(vpn):
            with open(vpn, encoding="utf-8") as stream:
                uri = stream.read().strip()
            if len(uri) + len(name) + 13 > 4096:
                await self.bot.send_document(chat, FSInputFile(vpn, filename=f"{name}-vpn.txt"),
                                        caption=f"{name} · 🔗 Скопируйте ссылку vpn:// целиком из файла в AmneziaVPN.")
            else:
                await self.bot.send_message(chat, f"{html.escape(name)} · AmneziaVPN\n<code>{html.escape(uri)}</code>", parse_mode="HTML")
            if not native_qr and os.path.isfile(conf):
                await self.send_qr_series(chat, uri, name)

    def ensure_vanilla_client_dirs(self):
        """Ваниль НЕ делает mkdir для /root/antizapret/client/* — каталоги приходят
        из setup. Если их нет (старая установка, ручная чистка), рендер в client.sh
        падает на редиректе '>' с ERR-trap. Создаём заранее — это безопасно."""
        base = os.path.dirname(self.vanilla_dir.rstrip("/"))
        for tree in ("amneziawg", "wireguard"):
            for svc in ("antizapret", "vpn"):
                os.makedirs(os.path.join(base, tree, svc), exist_ok=True)

    def run_export(self, conf: str, name: str, outdir: str) -> tuple:
        """awg-export.py: сперва venv-python бота, при неудаче — системный python3
        (segno/qrcode могут стоять только в одном из них). Возвращает код, лог и ссылку."""
        cmd_tail = [self.exporter, conf, "--name", name, "--outdir", outdir, "--all"]
        rc, out, err = self.run([self.python] + cmd_tail, timeout=60)
        if rc != 0 and self.python != "python3":
            rc, out, err = self.run(["python3"] + cmd_tail, timeout=60)
        try:
            uri = (Path(outdir) / (name + ".vpn")).read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            uri = None
        return rc, (err or out or "").strip(), uri

    async def send_vanilla_wg_files(self, chat: int, name: str):
        async with bot_jobs.activity(self.bot, chat), bot_jobs.wg_export(vanilla_file_base(name)):
            if self.is_admin(chat):
                if self.hub_script().is_file():
                    try:
                        files = await self.hub_call("wg-native-files", "", name)
                    except (ValueError, OSError, subprocess.SubprocessError):
                        files = {}  # Earlier CLI versions only support the existing AWG export below.
                    with tempfile.TemporaryDirectory() as tmp:
                        for mode, text in files.items():
                            label = {"az": "AntiZapret", "vpn": "Полный VPN"}[mode]
                            path = Path(tmp, f"{mode}-{vanilla_file_base(name)}-wg.conf")
                            path.write_bytes(text.encode())
                            await self.bot.send_document(chat, FSInputFile(path),
                                                    caption=f"📄 {name} · WireGuard · {label}", protect_content=False)
                await self._deliver_vanilla_wg(chat, name)

    async def _deliver_vanilla_wg(self, chat: int, name: str):
        """Стоковый WG-клиент: для обоих туннелей (antizapret split + vpn full)
        отдаём обфусцированный «-am» .conf, QR и ссылку vpn:// для приложения Amnezia.
        URI/QR генерим на лету через awg-export.py из готового -am конфига ванили.
        Если файлов нет — самолечение: mkdir каталогов + повторный client.sh 4
        (он идемпотентен: для существующего клиента ключи сохраняются, файлы
        профилей пересоздаются заново)."""
        def _find_all() -> dict:
            return {svc: find_vanilla_file(self.vanilla_dir, svc, name, "-am.conf")
                    for svc in ("antizapret", "vpn")}

        confs = _find_all()
        regen_tail = ""
        if not all(confs.values()):
            self.ensure_vanilla_client_dirs()
            rc, out, err = await bot_jobs.finish_in_thread(self.client_sh, ["4", name])
            regen_tail = (err or out or "").strip()[-700:]
            confs = _find_all()

        sent = 0
        for svc, label in (("antizapret", "AntiZapret"), ("vpn", "Полный VPN")):
            conf = confs.get(svc)
            if not conf:
                continue
            sent += 1
            await self.bot.send_document(chat, FSInputFile(conf, filename=os.path.basename(conf)),
                                    caption=f"📄 {name} · AmneziaWG 1.5 · {label}")
            # сгенерировать QR (.png) и vpn:// (.vpn + -vpn.png) рядом с конфигом
            base = os.path.splitext(conf)[0]                 # …/svc-name-(host)-am
            qr = base + ".conf.png"
            rc, elog, uri = await bot_jobs.finish_in_thread(self.run_export, conf, os.path.basename(base), os.path.dirname(conf))
            if rc != 0 and not os.path.exists(qr) and uri is None:
                hint = ("Проверьте окружение бота и повторите установку через AZ Hub."
                        if "ModuleNotFoundError" in elog or "ImportError" in elog else "")
                await self.bot.send_message(
                    chat, f"⚠️ {label}: QR/URI не сгенерированы. {hint}\n"
                          f"<code>{html.escape(elog[-500:])}</code>", parse_mode="HTML")
                continue
            if os.path.exists(qr) and os.path.getsize(qr) > 0:
                await self.bot.send_photo(chat, FSInputFile(qr),
                                     caption=f"📱 {name} · {label} · QR для AmneziaWG")
            else:
                await self.bot.send_message(
                    chat, f"ℹ️ {label}: QR не сгенерирован — конфиг не влезает в "
                          f"QR-код. Используйте файл .conf или ссылку vpn:// ниже.")
            if uri is not None:
                for chunk in (uri[i:i + 3800] for i in range(0, len(uri), 3800)):
                    await self.bot.send_message(chat, f"{html.escape(name)} · {html.escape(label)} · AmneziaVPN\n<code>{html.escape(chunk)}</code>",
                                           parse_mode="HTML")
        if not sent:
            msg = "⚠️ «-am» конфиги стокового клиента не найдены и пересоздать их не удалось."
            if not os.path.exists("/etc/wireguard/templates/antizapret-client-am.conf"):
                msg += ("\n\nПричина: на сервере нет шаблонов "
                        "<code>/etc/wireguard/templates/*-am.conf</code> — установленный "
                        "AntiZapret старой версии, без AmneziaWG-профилей. "
                        "Обновите AntiZapret из терминала (🔎 Проверка обновлений подскажет команду), "
                        "затем нажмите «Скачать» ещё раз.")
            elif regen_tail:
                msg += f"\n\nВывод client.sh:\n<code>{html.escape(regen_tail)}</code>"
            await self.bot.send_message(chat, msg, parse_mode="HTML")

    async def send_ovpn_files(self, chat: int, name: str):
        sent = 0
        for sub, label in (("antizapret", "AntiZapret"), ("vpn", "Полный VPN")):
            conf = find_vanilla_file(self.ovpn_dir, sub, name, ".ovpn")
            if conf:
                await self.bot.send_document(chat, FSInputFile(conf, filename=os.path.basename(conf)),
                                        caption=f"📄 {name} · OpenVPN · {label}")
                sent += 1
        if not sent:
            await self.bot.send_message(chat, "⚠️ .ovpn не найдены.")
