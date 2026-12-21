"""Interactive disaster recovery from a trusted pair of exports. No Telegram dependency."""
import argparse
from contextlib import contextmanager
import fcntl
import getpass
import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit

import az_backup as backup
import az_geo
import az_stock
import awg_archive as awg
import recovery_info as info
import restore_guide
from awg_archive import require
from az_stock import REQUIRED

PROJECT = Path(__file__).resolve().parents[2]
ROOTS = {"wireguard", "easyrsa3", "config", "custom", "knot-resolver"}
RESUME = "bash /var/lib/az-hub/recovery/project/install.sh --recover"
CA_CERT = "easyrsa3/pki/ca.crt"


def ca_mode(mode: int) -> int:
    """Keep normal certificate read permissions, never trust executable or writable-by-others modes."""
    return mode if mode in (0o400, 0o440, 0o444, 0o600, 0o640, 0o644) else 0o600


def stock_keys(path):
    # The native installer extracts with GNU tar as root. Reject links, duplicates,
    # non-portable paths and special files even for externally verified input.
    seen, keys, present = set(), {}, set()
    with gzip.open(path) as stream:
        size = 0
        while block := stream.read(1024 * 1024):
            size += len(block)
            require(size <= awg.LIMIT, "Слишком большой штатный архив")
    with tarfile.open(path, "r:gz") as archive:
        for item in archive:
            parts = PurePosixPath(item.name).parts
            require(parts and parts[0] in ROOTS and ".." not in parts and
                    item.name == "/".join(parts) and item.name.isprintable() and
                    item.name not in seen and len(seen) < 100000 and
                    (item.isdir() or (item.isfile() and len(parts) > 1 and not item.mode & 0o6000)),
                    "Проверьте пути, ссылки и права штатного архива")
            seen.add(item.name)
            if item.name in REQUIRED and item.isfile() and item.size:
                present.add(item.name)
                if item.name in info.IDENTITY:
                    with archive.extractfile(item) as f:
                        keys[item.name] = hashlib.file_digest(f, "sha256").hexdigest()
    require(present == REQUIRED, "Неполная копия AntiZapret")
    return keys


def select(home, explicit, pattern):
    files = [explicit] if explicit else sorted(p for p in home.glob(pattern) if p.name.endswith((".tar.gz", ".tar.gz.enc")))
    require(len(files) == 1 and not files[0].is_symlink() and files[0].is_file(),
            "Укажите ровно один файл через --stock и --hub. Сначала соедините части архива")
    return files[0].absolute()


def check(path, expected):
    require(re.fullmatch("[0-9a-f]{64}", expected) and not path.is_symlink() and
            path.is_file() and backup.digest(path) == expected, "Не совпадает доверенная SHA256 для " + path.name)


def pair(stock, hub, stage, sums, password):
    check(stock, sums["stock"])
    check(hub, sums["hub"])
    keys = stock_keys(stock)
    try:
        if password:
            os.environ["BACKUP_PASS"] = password
        awg.unpack(hub, stage, None, project=backup.PROJECT, roots=backup.ROOTS)
    finally:
        os.environ.pop("BACKUP_PASS", None)
    require((stage / "MANIFEST").read_text().splitlines()[0] == backup.FORMAT, "Неверная версия AZ-Hub")
    meta = info.load(stage / "hub/recovery.json")
    require(not meta or meta.get("version") == 1, "Неизвестный формат параметров установки")
    if meta.get("identity"):
        require(meta["identity"] == keys, "Архивы относятся к разным базам AntiZapret")
    else:
        print("Старая копия без отпечатков базы. Вручную проверьте, что оба архива с одного VPS.")
    return keys


def address(url):
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username and
            not parsed.password and not parsed.query and not parsed.fragment, "Проверьте адрес HTTPS")
    return ["--host", parsed.hostname, "--port", str(parsed.port or 443)]


def steps(stage, work, changes, keep):
    data = stage / "hub"
    meta, v, page = [info.mapped(info.load(data / name), changes, keep)
                     for name in ("recovery.json", "state.json", "page.json")]
    print("AntiZapret · повторите исходные подсети, DNS и порты в штатном мастере.")
    for key, value in sorted(meta.get("base", {}).items()):
        if key in info.BASE_FIELDS:
            print(key, ascii(value))
    print("При переносе укажите новый адрес также в AntiZapret. Проверьте DNS и доступ по SSH.")
    commands = []
    etc = stage / "amneziawg"
    if (etc / "services.env").exists():
        plan = awg.env(etc / "services.env")
        slots = awg.layers(etc, plan)
        require(slots and set(slots) <= {"2", "3"} and slots.get("3") != "3",
                "Старую схему AWG 3.0 или параллельные версии подготовьте вручную")
        args = ["--awg", "both" if len(slots) == 2 else next(iter(slots)), "--no-bot", "--preset", "medium"]
        if slots.get("3") == "31":
            args.append("--awg31")
        for slot in slots:
            ports = [plan[p] for _, _, p, _ in awg.interfaces(plan, slot)]
            require(len(ports) == 2 and all(p.isdigit() and 0 < int(p) <= 65535 for p in ports), "Проверьте порты AWG")
            args += ["--awg-ports" if slot == "2" else "--awg3-ports", ",".join(ports)]
        commands.append(("AWG", args))
    if v:
        import manage
        manage.p.validate(v)
        print("VLESS", v["host"], "клиентов", len(v["users"]), "общий 443", v.get("shared_443", "off"))
        managed = meta.get("https")
        if not managed and page.get("managed") and page.get("base"):
            managed = page["base"].removesuffix("/connect") + "/az"
        if managed:
            commands.append(("HTTPS", ["--vless-https", "--prepare-site", *address(managed)]))
        elif v.get("base"):
            print("В архиве нет параметров встроенного HTTPS. Подготовьте внешний прокси вручную.")
            require(not (v.get("shared_443") or v.get("tls_port")), "Для общего HTTPS нужны параметры исходного порта")
        args = ["--vless", "--download", "--restore", str(work / "empty.json"), "--accept-clients"]
        commands.extend([("Проверка VLESS", args + ["--plan"]), ("VLESS", args)])
    if page.get("base"):
        if not page.get("managed"):
            # Reject an unsupported external proxy layout before installing the base.
            # Rewriting a published URL here would invalidate previously issued links.
            base = page["base"]
            require(isinstance(base, str) and re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]+)?/connect", base)
                    and urlsplit(base).hostname and urlsplit(base).port != 0,
                    "Для автоматического переноса внешней страницы нужен HTTPS-адрес с путём /connect. "
                    "Проверьте исходную настройку прокси. Ссылки не изменены.")
        args = address(page["base"]) if page.get("managed") else ["--external-base", page["base"]]
        commands.append(("Страница", ["--page", "--yes", *args]))
    if page and not page.get("enabled"):
        commands.append(("Отключение новой выдачи", ["--page", "--off"]))
    commands.append(("Управление", ["--vless-tools" if v else "--page-tools", "--yes"]))
    for label, args in commands:
        print(label, " ".join(args))
    if any(label in ("HTTPS", "Страница") and "--host" in args for label, args in commands):
        print("Для сертификата нужны DNS, доступный TCP 80 и согласие с условиями Let's Encrypt.")
    print("После переноса проверьте дополнительные порты HTTPS, настройки WARP и внешние службы отдельно.")
    print("Старые ссылки и публикации будут возвращены." if keep else "Потребуется выдать новые ссылки.")
    print("При смене адреса раздайте обновлённые конфиги. Ключи из архива снова получат доступ.")
    return commands, dict(v, users={}) if v else {}


def run(args, interactive=False):
    subprocess.run(args, check=True, stdin=None if interactive else subprocess.DEVNULL,
                   start_new_session=not interactive, umask=0o022)


def confirm(prompt):
    require(yes(prompt), "Остановлено")


def yes(prompt):
    while True:
        answer = input(prompt + " [да/Н] ").strip().lower()
        if answer in ("да", "д", "yes", "y"):
            return True
        if answer in ("", "нет", "н", "no", "n"):
            return False
        print("Введите да или нет.")


def copy_stream(inp, out):
    os.fchmod(out.fileno(), 0o600)
    shutil.copyfileobj(inp, out)
    out.flush()
    os.fsync(out.fileno())


def private_copy(src, dst):
    with src.open("rb") as inp, dst.open("xb") as out:
        copy_stream(inp, out)


@contextmanager
def install_archive(source, target, expected, *, temporary):
    """Expose decrypted stock data only while the native installer needs it."""
    if target.exists() or not temporary:
        if not target.exists():
            private_copy(source, target)
        check(target, expected)
        yield
        return
    with source.open("rb") as inp, target.open("xb") as out:
        try:
            copy_stream(inp, out)
            check(target, expected)
            yield
        finally:
            # The installer normally consumes the file. Never unlink a replacement.
            try:
                current = target.lstat()
            except FileNotFoundError:
                pass
            else:
                if os.path.samestat(current, os.fstat(out.fileno())):
                    target.unlink()


def project_copy(src, dest):
    dest.mkdir()
    for name in ("overlay", "bot", "patches", "vless", "hub", "docs"):
        shutil.copytree(src / name, dest / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".venv", "bot.env"))
    for name in ("install.sh", "update.sh", "LICENSE", "README.md"):
        shutil.copy2(src / name, dest / name)
    # Persist the installing tree's identity before reboot, independently of the backup.
    from component_bundle import revision
    label = revision(src)
    if label:
        (dest / "revision.txt").write_bytes(label)


def checkpoint(work, state, **values):
    state.update(values)
    info.write(work / "state.json", state)
    fd = os.open(work, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def clean(root, stock):
    h = backup.Hub(root)
    home = root / "root"
    for path in [home / name for name in ROOTS | {"antizapret"}] + [
            h.code, root / "var/lib/az-hub/state", h.etc, h.v.parent, h.page.parent, root / "etc/az-subscription",
            root / "etc/wireguard/antizapret.conf", root / "etc/openvpn/easyrsa3",
            root / "etc/systemd/system/awg-stats.timer", root / "opt/antizapret-vless"]:
        require(not path.exists() and not path.is_symlink(), f"На цели уже есть {path}. Нужен чистый VPS")
    require(all(p == stock for p in home.glob("backup*.tar.gz")), "Уберите другие backup*.tar.gz из /root")


def verify_base(root, keys):
    require(all((root / "root/antizapret" / name).is_file() for name in ("client.sh", "up.sh")) and
            info.hashes(root) == keys, "Не подтверждено восстановление ключей AntiZapret. Проверьте базу вручную")


def verify_peers(root, stock):
    # Native setup can rewrite addresses, comments and ports. Compare peer keys only.
    def peers(data):
        return sorted(re.findall(rb"(?mi)^[ \t]*PublicKey[ \t]*=[ \t]*([^\s#]+)", data))
    with tarfile.open(stock, "r:gz") as archive:
        # Also check a resumed import where the original installer never reached finish().
        cert = root / "etc/openvpn" / CA_CERT
        meta = cert.lstat()
        allowed = ca_mode(archive.getmember(CA_CERT).mode)
        require(cert.resolve() == cert and stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
                and meta.st_uid == os.geteuid() and meta.st_mode & 0o400
                and not stat.S_IMODE(meta.st_mode) & ~allowed,
                "Проверьте владельца и права восстановленного ca.crt")
        for mode in ("antizapret", "vpn"):
            name = f"wireguard/{mode}.conf"
            with archive.extractfile(name) as src:
                require(peers(src.read()) == peers((root / "etc" / name).read_bytes()),
                        f"Изменился список клиентов {name}. Проверьте штатное восстановление")
        for item in archive:
            if item.isfile() and item.name.startswith("easyrsa3/pki/issued/") and item.name.endswith(".crt"):
                with archive.extractfile(item) as src:
                    require(hashlib.file_digest(src, "sha256").hexdigest() ==
                            backup.digest(root / "etc/openvpn" / item.name),
                            "Не подтверждено восстановление выданных сертификатов OpenVPN")


HOLD = "[Unit]\nConditionPathExists=!/var/lib/az-hub/recovery/state.json\n"


def release_stats(root, call):
    drop = root / "etc/systemd/system/awg-stats.service.d/az-hub-recovery.conf"
    if drop.exists():
        require(not drop.is_symlink() and drop.read_text() == HOLD, "Чужая настройка службы статистики")
        drop.unlink()
    call(["systemctl", "daemon-reload"])


def pause_stats(root, call):
    # A fresh timer must not collect the restored stock peers before the DB migration.
    drop = root / "etc/systemd/system/awg-stats.service.d/az-hub-recovery.conf"
    drop.parent.mkdir(parents=True, exist_ok=True)
    require(not drop.is_symlink() and (not drop.exists() or drop.read_text() == HOLD),
            "Чужая настройка службы статистики")
    drop.write_text(HOLD)
    call(["systemctl", "daemon-reload"])



def advance(root, work, state, keys, commands, empty, password, call=run, ask=confirm, plain=None):
    script = ["bash", str(work / "project/install.sh")]
    boot = (root / "proc/sys/kernel/random/boot_id").read_text().strip()
    phase = state["phase"]
    if phase == "installing" and not (root / "root/antizapret").exists():
        clean(root, root / "root" / state["target"])
        ask("База не найдена. Проверили причину остановки и готовы повторить установку?")
        phase = "base"
    if phase == "base":
        source = plain or work / state["stock"]
        target = root / "root" / state["target"]
        clean(root, target)
        require(not (root / "run/reboot-required").exists(), "Сначала перезагрузите ОС и повторите мастер")
        expected = backup.digest(plain) if plain else state["sums"]["stock"]
        with install_archive(source, target, expected, temporary=plain is not None):
            checkpoint(work, state, phase="installing", boot=boot)
            call(script + ["--install-base"], True)
        verify_base(root, keys)
        checkpoint(work, state, phase="reboot")
        phase = "reboot"
    if phase == "installing":
        verify_base(root, keys)
        ask("Установка прервалась. Проверили завершение штатной установки и работу базы?")
        checkpoint(work, state, phase="reboot")
        phase = "reboot"
    if phase == "reboot" and state["boot"] == boot:
        print("Проверьте SSH во втором окне и перезагрузите VPS вручную. После входа выполните\n" + RESUME)
        return
    verify_base(root, keys)
    verify_peers(root, plain or work / state["stock"])
    require(phase in ("reboot", "components", "migrate", "finish"), "Проверьте состояние восстановления")
    if phase != "finish":
        ask("После перезагрузки SSH и AntiZapret работают, DNS готов. Продолжить?")
        if empty:
            info.write(work / "empty.json", empty)
        pause_stats(root, call)
        if phase != "migrate":
            for i, (label, args) in enumerate(commands):
                if i < state.get("next", 0):
                    continue
                if state.get("running"):
                    require(state["running"] == label, "Изменился план установки")
                    choice = input("Прерван этап " + label + ". Проверьте результат вручную. "
                                   "Введите готово, если он завершён, повтор для повторного запуска или Enter для выхода ").strip()
                    require(choice in ("готово", "повтор"), "Остановлено")
                else:
                    choice = "повтор"
                checkpoint(work, state, phase="components", running=label)
                if choice == "повтор":
                    call(script + args)
                checkpoint(work, state, next=i + 1, running="")
            checkpoint(work, state, phase="migrate")
        require(not state.get("applying"), "Прервано применение данных. Проверьте результат и аварийную копию вручную")
        cmd = script + ["--hub-backup", "restore", str(work / state["hub"]), "--migrate",
                        "--sha256", state["sums"]["hub"]]
        for item in state["maps"]:
            cmd += ["--map-host", item]
        if state["keep"]:
            cmd.append("--keep-links")
        try:
            if password:
                os.environ["BACKUP_PASS"] = password
            call(cmd + ["--plan"])
            ask("Вернуть клиентов, ключи и права по этому плану, включая отозванные после снимка?")
            checkpoint(work, state, applying=True)
            if password:
                os.environ["BACKUP_PASS"] = password
            call(cmd + ["--apply", "--accept-clients"])
            checkpoint(work, state, phase="finish", applying=False)
        finally:
            os.environ.pop("BACKUP_PASS", None)
    if az_geo.mode(root / "etc/az-hub") == "local":
        schedule = az_geo.PERIODS[az_geo.period(root / "etc/az-hub")]
        print(f"Локальные геобазы не входят в резервную копию. Автообновление · {schedule}.")
        if yes("Скачать базы сразу после переноса?"):
            checkpoint(work, state, geo=True)
    release_stats(root, call)
    (work / "empty.json").unlink(missing_ok=True)
    call(["systemctl", "is-active", "--quiet", "awg-stats.timer"])
    tools = "--vless-tools" if empty else "--page-tools"
    print("Данные перенесены. Проверьте отозванные ключи, DNS, порты и подключения.")
    print("Для Telegram остановите прежний экземпляр и подключите бота отдельно\n",
          *script, tools, "--bot")
    print("Локальные геобазы можно загрузить заново. Защищённые копии остались в", work)
    (work / "state.json").rename(work / "completed.json")
    if state.get("geo"):
        try:
            call(["/usr/bin/python3", "-IB", "/opt/antizapret-awg/az_geo.py", "update"])
        except (OSError, subprocess.CalledProcessError):
            print("Повторите загрузку через Информация → Геолокация → Обновить базы.")
    try:
        call(["/usr/local/bin/awg-doctor"])
    except (OSError, subprocess.CalledProcessError):
        print("Перенос завершён с предупреждением. Разберите отчёт awg-doctor перед выдачей доступа.")
    if yes("Настроить Telegram-бота сейчас?"):
        call(script + [tools, "--bot"], True)


def inputs(args, home, scratch):
    guide = args.guide or home / "restore.txt"
    if args.manual or not (args.guide or guide.exists() or guide.is_symlink()):
        files = dict(stock=select(home, args.stock, "backup*.tar.gz*"), hub=select(home, args.hub, "hub*.tar.gz*"))
        sums = {}
        for k, path in files.items():
            value = getattr(args, k + "_sha256") or input(f"SHA256 {path.name} из сохранённой инструкции ")
            sums[k] = value.strip().lower()
        return files, sums

    print("Проверяю архивы по", guide)
    print("Используйте только собственную сохранённую инструкцию. Замена всех трёх файлов подменит и суммы.")
    records = restore_guide.read(guide)
    files, sums = {}, {}
    for kind, (name, expected, count) in records.items():
        pinned = getattr(args, kind + "_sha256")
        require(not pinned or pinned.lower() == expected, "Переданная SHA256 отличается от restore.txt")
        sums[kind] = expected
        path = (getattr(args, kind) or guide.parent / name).absolute()
        require(path.name == name, "Имя архива отличается от restore.txt. Для другой пары используйте --manual")
        if count == 1 or path.exists() or path.is_symlink():
            files[kind] = path
            continue
        parts = [path.with_name(f"{name}.part{i:03}") for i in range(1, count + 1)]
        require(sorted(path.parent.glob(name + ".part*")) == parts and
                all(not part.is_symlink() and part.is_file() for part in parts),
                f"Проверьте все {count} частей {name}")
        files[kind] = scratch / name
        with files[kind].open("xb") as dst:
            for part in parts:
                with part.open("rb") as src:
                    shutil.copyfileobj(src, dst)
    return files, sums


def options(argv=None):
    parser = argparse.ArgumentParser(description="Аварийное восстановление на чистом VPS")
    parser.add_argument("--plan", action="store_true", help="только проверить архивы и показать этапы")
    receipt = parser.add_mutually_exclusive_group()
    receipt.add_argument("--guide", type=Path, help="инструкция рядом с архивами, по умолчанию /root/restore.txt")
    receipt.add_argument("--manual", action="store_true", help="ввести сохранённые SHA256 вручную")
    for kind in ("stock", "hub"):
        parser.add_argument("--" + kind, type=Path)
        parser.add_argument("--" + kind + "-sha256")
    parser.add_argument("--map-host", action="append", default=[], metavar="OLD=NEW")
    parser.add_argument("--keep-links", action="store_true")
    return parser.parse_args(argv)


def main(args, root=Path("/"), call=run):
    with tempfile.TemporaryDirectory(prefix="az-parts-") as tmp:
        return recover(args, root, call, Path(tmp))


def recover(args, root, call, scratch):
    home = root / "root"
    work = root / "var/lib/az-hub/recovery"
    require(not work.is_symlink() and (not work.exists() or
            (work.stat().st_uid == os.geteuid() and not work.stat().st_mode & 0o077)), "Проверьте права каталога восстановления")
    state = info.load(work / "state.json")
    if state:
        require(not any(value for k, value in vars(args).items() if k != "plan"),
                "Продолжайте без дополнительных параметров")
        files = {k: work / state[k] for k in ("stock", "hub")}
        sums = state["sums"]
    else:
        files, sums = inputs(args, home, scratch)
    password = os.environ.pop("BACKUP_PASS", "")
    if any(map(awg.encrypted_name, files.values())) and not password:
        password = getpass.getpass("Пароль AZ-Hub ")
        require(password, "Нужен пароль")
    with tempfile.TemporaryDirectory(prefix="az-check-") as temp:
        stage = Path(temp) / "snapshot"
        plain = None
        if awg.encrypted_name(files["stock"]):
            check(files["stock"], sums["stock"])
            plain = az_stock.open_stock(files["stock"], Path(temp), password)
        checked = dict(sums, stock=backup.digest(plain)) if plain else sums
        keys = pair(plain or files["stock"], files["hub"], stage, checked, password)
        if not state:
            maps = list(args.map_host)
            keep = args.keep_links
            v, page = [info.load(stage / "hub" / name) for name in ("state.json", "page.json")]
            hosts = {v.get("host"), *(urlsplit(obj.get("base", "")).hostname for obj in (v, page))}
            print("Адреса VLESS и страницы", ", ".join(sorted(filter(None, hosts))) or "—")
            if not args.plan:
                while answer := input("Замена адреса AZ-Hub OLD=NEW, Enter для продолжения без других замен ").strip():
                    maps.append(answer)
                if not keep:
                    changes = info.mapping(maps)
                    urls = [urlsplit(obj.get("base", "")).hostname for obj in (v, page)]
                    if not any(host in changes for host in urls):
                        keep = yes("Вернуть прежние ссылки и публичные описания?")
            state_new = dict(phase="base", sums=sums, maps=maps, keep=keep, stock="stock.tar.gz.enc" if plain else "stock.tar.gz",
                             branch=os.environ.get("AWG_REPO_BRANCH", "alpha"),
                             hub="hub.tar.gz" + (".enc" if awg.encrypted_name(files["hub"]) else ""),
                             target=files["stock"].name if files["stock"].parent == home and
                             files["stock"].match("backup*.tar.gz") else "backup-recovery.tar.gz")
        selected = state or state_new
        changes = info.mapping(selected["maps"])
        if changes:
            info.remap(stage, changes, None, selected["keep"], preview=True)
            print("Замены", ", ".join(selected["maps"]))
        commands, empty = steps(stage, work, changes, selected["keep"])
        if args.plan:
            print("Только проверка архивов. Этап", selected["phase"])
            return
        if not state:
            clean(root, files["stock"])
            require(not work.exists(), "Сохраните предыдущий каталог восстановления отдельно")
            confirm("Чистый VPS, консоль доступна, архивы доверенные. Установить базу и выполнить её пользовательские скрипты?")
            work.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=work.parent) as tmp:
                pending = Path(tmp) / "pending"
                pending.mkdir(mode=0o700)
                project_copy(PROJECT, pending / "project")
                for k, src in files.items():
                    dest = pending / selected[k]
                    private_copy(src, dest)
                    check(dest, sums[k])
                checkpoint(pending, selected)
                pending.rename(work)
        print("Для продолжения после перезагрузки или обрыва SSH\n" + RESUME, flush=True)
        print("На время переноса статистика приостанавливается. При отмене см.", work / "project/docs/hub-backup.md")
        os.environ["AWG_REPO_BRANCH"] = selected["branch"]
        advance(root, work, selected, keys, commands, empty, password, call, plain=plain)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        args = options()
        if args.plan:
            main(args)
        else:
            require(os.geteuid() == 0 and sys.stdin.isatty(), "Нужны root и интерактивный терминал")
            with open("/run/az-hub-recover.lock", "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                main(args)
    except (OSError, EOFError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Восстановление остановлено. {exc}")
