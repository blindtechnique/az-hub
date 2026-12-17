"""Same-server recovery. Never grant migration or client replacement from this menu."""
from contextlib import contextmanager
import getpass
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess as sp
import tempfile

import az_console as ui
import az_stock as stock
import awg_archive
import hub_update as hub
import restore_guide
import update_recovery as recovery
from az_console_maintenance import BUNDLE, PATH
from update_install import BACKUPS

PENDING = BACKUPS / ".console-resume"
BOOT = Path("/proc/sys/kernel/random/boot_id")
HOME = Path("/root")
LABELS = {"both": "Оба архива по restore.txt", "hub": "Только AZ Hub",
          "stock": "Только AntiZapret", "awg": "Прежний архив AWG"}


def copy_archive(source, dest, parts=1, expected=None):
    if not source.is_absolute() or source.is_symlink():
        raise ValueError("Укажите полный путь к обычному файлу.")
    with dest.open("xb") as out:
        for i in range(1, parts + 1):
            item = source if parts == 1 else source.with_name(f"{source.name}.part{i:03d}")
            with os.fdopen(os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
                if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
                    raise ValueError("Нужен обычный файл архива.")
                shutil.copyfileobj(src, out)
        out.flush()
        os.fsync(out.fileno())
    if not dest.stat().st_size or (expected and stock.checksum(dest) != expected):
        raise ValueError("Не совпадает SHA256 или архив пуст.")
    return dest


def prepare(kind, source, tmp):
    if kind == "both":
        guide = source / "restore.txt" if source.is_dir() else source
        records = restore_guide.read(guide)
        return {key: copy_archive(guide.parent / name, tmp / name, parts, digest)
                for key, (name, digest, parts) in records.items()}
    return {kind: copy_archive(source, tmp / source.name)}


def checked(cmd, password=""):
    env = {"PATH": PATH}
    if password:
        env["BACKUP_PASS"] = password
    result = sp.run(cmd, env=env, stdin=sp.DEVNULL, capture_output=True, text=True)
    lines = [ui.clean(line) for line in (result.stdout + "\n" + result.stderr).splitlines() if line.strip()]
    if result.returncode:
        raise ValueError(lines[-1] if lines else "Проверка архива не пройдена.")
    return lines


def command(kind, path, apply=False):
    if kind == "hub":
        return ["/usr/bin/python3", "-IB", BUNDLE, "hub-backup", "restore", path,
                "--apply" if apply else "--plan"]
    if kind == "awg":
        return ["bash", BUNDLE.parent / "awg-backup.sh", "restore", path, "--preserve-profiles",
                *([] if apply else ["--plan"])]
    raise ValueError("Неизвестный формат архива")


def review(files, password):
    lines = []
    for kind, path in files.items():
        lines.append(LABELS[kind].removeprefix("Только ") + " · " + ui.clean(path.name))
        if kind == "stock":
            stock.stage(HOME, BACKUPS, path, plan=True)
            stock.check_profiles(path)
            lines.append("Сверены ключи WG, сертификаты и реестр OpenVPN.")
        else:
            lines.extend(checked(command(kind, path), password))
    return lines


@contextmanager
def maintenance_lock():
    with recovery.LOCK.open("a") as guard:
        stock.reserve_backup(guard)
        if recovery.pending() or (recovery.AWG / "pending.json").exists():
            raise ValueError("Сначала завершите обновление AZ Hub.")
        if not sp.run(["systemctl", "is-active", "--quiet", "az-hub-stock-restore"]).returncode:
            raise ValueError("Уже выполняется восстановление AntiZapret.")
        yield


def remember(path, digest):
    if PENDING.exists():
        raise ValueError("Сначала завершите или отмените второй шаг.")
    with tempfile.TemporaryDirectory(dir=BACKUPS) as tmp:
        folder = Path(tmp) / "resume"
        folder.mkdir(mode=0o700)
        os.link(path, folder / path.name)
        record = {"stock": digest, "boot": BOOT.read_text(), "name": path.name, "sha": stock.checksum(path)}
        recovery.atomic(folder / "state.json", json.dumps(record).encode())
        folder.rename(PENDING)
        recovery.sync(BACKUPS)


def resume_file():
    record = json.loads((PENDING / "state.json").read_bytes())
    done = PENDING / "stock-ok"
    if not done.is_file() or done.read_text() != record["stock"]:
        raise ValueError("Нет подтверждения восстановления AntiZapret. Проверьте journalctl -u az-hub-stock-restore.")
    if record["boot"] == BOOT.read_text():
        raise ValueError("Сначала дождитесь штатного восстановления и перезагрузки.")
    name = record["name"]
    restore_guide.validate("hub", name, record["sha"], 1)
    path = PENDING / name
    if path.is_symlink() or stock.checksum(path) != record["sha"]:
        raise ValueError("Повреждён отложенный архив AZ Hub.")
    return path


def native(files):
    digest = stock.stage(HOME, BACKUPS, files["stock"])
    if "hub" in files:
        remember(files["hub"], digest)
    print("  Запускаю штатное восстановление. После перезагрузки проверьте WG и OpenVPN.", flush=True)
    if "hub" in files:
        print("  Затем откройте az-hub → Восстановить из архива → Продолжить AZ Hub.", flush=True)
    sp.run(["systemd-run", "--quiet", "--collect", "--unit=az-hub-stock-restore", "-p", "Type=exec",
            *hub.job_properties("restore"), "--", "/usr/bin/python3", "-IB", BUNDLE, "stock-backup",
            "restore-pair" if "hub" in files else "restore-safe", digest], check=True)
    print("  Запуск принят. Журнал · journalctl -u az-hub-stock-restore")
    return 10


def review_pages(lines):
    import textwrap
    width, height = shutil.get_terminal_size((80, 24))
    size = max(2, height - 12)
    visible = [row for line in lines for row in textwrap.wrap(line, width=max(16, width - 6))]
    pages = [visible[i:i+size] for i in range(0, len(visible), size)]
    index = 0
    while pages:
        last = index == len(pages) - 1
        rows = ["Перейти к подтверждению" if last else "Далее"]
        if index:
            rows.append("Предыдущая страница")
        action = ui.choose(f"План восстановления · {index+1}/{len(pages)}", rows,
                           "\n".join(pages[index]), "Отмена", default=0 if last else 1)
        if not action:
            return False
        if last and action == 1:
            return True
        index += 1 if action == 1 else -1
    return False


def restore(kind, source, resume=False):
    stock.private_directory(BACKUPS)
    with tempfile.TemporaryDirectory(dir=BACKUPS) as tmp:
        files = prepare(kind, source, Path(tmp))
        password = ""
        if any(map(awg_archive.encrypted_name, files.values())):
            if not os.isatty(0):
                raise ValueError("Для ввода пароля нужен интерактивный терминал.")
            password = getpass.getpass("Пароль архива · ")
            if not password:
                return
        if "stock" in files and awg_archive.encrypted_name(files["stock"]):
            private = Path(tmp) / "native"
            private.mkdir(mode=0o700)
            files["stock"] = stock.open_stock(files["stock"], private, password)
        lines = review(files, password)
        if not review_pages(lines):
            return
        warnings = [LABELS[kind], ui.clean(source), "Возможен перерыв связи."]
        if "stock" in files:
            warnings += ["Заменятся настройки и пользовательские скрипты AntiZapret.",
                         "Сервер перезагрузится. Проверьте доступ к консоли хостера."]
            if kind == "both":
                warnings.append("После перезагрузки подтвердите AZ Hub отдельным шагом.")
        if resume:
            warnings.append("Продолжайте только после успешной проверки штатных подключений.")
        if not ui.approve("Восстановить на этом сервере?", warnings):
            return
        with maintenance_lock():
            if resume and stock.checksum(resume_file()) != stock.checksum(files["hub"]):
                raise ValueError("Изменился архив второго шага.")
            if review(files, password) != lines:
                raise ValueError("План изменился. Повторите проверку.")
            if "stock" in files:
                return native(files)
            if kind == "awg":
                print("  Страховочная копия AWG", flush=True)
                from az_schedule import server_password
                print("\n".join(checked(["bash", BUNDLE.parent / "awg-backup.sh", "backup"], server_password())))
            print("\n".join(checked(command(kind, files[kind], True), password)))
            if resume:
                shutil.rmtree(PENDING)
        input("  Восстановление завершено. Проверьте подключения. Enter  ·  Назад ")


def choose_source(kind):
    if kind == "both":
        sets = sorted((p for folder in (BACKUPS, BACKUPS / "scheduled") for p in folder.glob("set-*")
                       if not p.is_symlink() and (p / "restore.txt").is_file()),
                      key=lambda p: p.name, reverse=True)
        if sets:
            names = [("По расписанию" if p.parent != BACKUPS else "Вручную") + " · " + p.name[4:] for p in sets]
            choice = ui.choose("Комплект", [*names, "Указать путь к restore.txt"], default=0)
            if not choice:
                return
            if choice <= len(sets):
                return sets[choice - 1]
    path = input("  Полный путь к " + ("restore.txt" if kind == "both" else "архиву") + " · Enter для отмены › ").strip()
    return Path(path) if path else None


def restore_menu():
    while True:
        actions = ["resume", "discard"] if PENDING.exists() else list(LABELS)
        labels = dict(LABELS, resume="Продолжить AZ Hub", discard="Отменить второй шаг")
        n = ui.choose("Восстановление", [labels[k] for k in actions],
                      "Только для копий этого сервера. Сначала проверка и план.\n"
                      "Штатное восстановление AntiZapret перезагрузит сервер.", default=0)
        if not n:
            return
        try:
            kind = actions[n - 1]
            if kind == "discard":
                if ui.approve("Отменить второй шаг?", ["Исходные копии останутся. Изменения AntiZapret сохранятся."]):
                    with maintenance_lock():
                        shutil.rmtree(PENDING)
                continue
            resume = kind == "resume"
            source = resume_file() if resume else choose_source(kind)
            if source and restore("hub" if resume else kind, source, resume):
                return 10
        except ui.ERRORS as exc:
            print(ui.paint(ui.message(exc), "31"))
            input("  Enter  ·  К выбору архива ")
