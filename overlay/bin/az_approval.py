"""One-use, local root approval for a specific Telegram operation."""
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time

POLICY = "etc/az-hub-approvals"
# Keep the first two bits compatible with the original on-... policy.
SCOPES = {"admin-roles": ("roles", "Роли администраторов"),
          "archives": ("restore", "Восстановление"),
          "update-plans": ("hub", "Обновление AZ Hub"),
          "base-plans": ("base", "Обновление AntiZapret"),
          "components": ("components", "Установка компонентов")}
LEGACY = {"admin-roles", "archives"}
VERBS = {"add": "добавить администратора", "remove": "удалить администратора",
         "promote": "назначить суперадмином", "demote": "снять права суперадмина"}


def policy(root: Path) -> str:
    path = root / POLICY
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ""
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("Проверьте права файла подтверждений.")
    value = path.read_text()
    if not re.fullmatch(r"(?:on|off|v2-[01]{5})-[0-9a-f]{32}", value):
        raise ValueError("Повреждены настройки подтверждений.")
    return value


def store(path: Path, value: str) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as tmp:
        tmp.write(value)
        tmp.flush()
        os.fsync(tmp.fileno())
    try:
        os.replace(tmp.name, path)
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def enabled(value: str) -> set[str]:
    if value.startswith("on-"):
        return LEGACY.copy()
    if value.startswith("v2-"):
        return {k for k, flag in zip(SCOPES, value.split("-")[1], strict=True) if flag == "1"}
    return set()


def missing(root: Path) -> list[str] | None:
    """Public category aliases only. Never return the policy nonce over IPC."""
    try:
        active = enabled(policy(root))
    except (OSError, ValueError):
        return None
    return [alias for key, (alias, _) in SCOPES.items() if key not in active]


def configure(root: Path, action: str, *, initial: bool = False) -> str:
    path = root / POLICY
    # Serialize read/modify/write without locking the file replaced by store().
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        previous = policy(root)
        if initial and previous:
            return previous
        selected = enabled(previous)
        name, _, setting = action.partition(":")
        if initial and action == "legacy":
            selected = LEGACY.copy()
        elif action == "add-components":
            if "components" in selected:
                return previous
            selected.add("components")
        elif action == "add-core":
            # A console opt-in must not undo existing or concurrent protections.
            if LEGACY <= selected:
                return previous
            selected.update(LEGACY)
        elif action in ("on", "off"):
            selected = set(SCOPES) if action == "on" else set()
        else:
            keys = {alias: key for key, (alias, _) in SCOPES.items()}
            if name not in keys or setting not in ("on", "off"):
                raise ValueError("Проверьте категорию и режим подтверждения.")
            if setting == "on":
                selected.add(keys[name])
            else:
                selected.discard(keys[name])
        prefix = "v2-" + "".join("1" if k in selected else "0" for k in SCOPES)
        if selected == LEGACY or not selected:
            prefix = "on" if selected else "off"
        value = prefix + "-" + secrets.token_hex(16)
        store(path, value)
        return value
    finally:
        os.close(fd)


def prepare(root: Path, scope: str, record: dict, result: dict) -> None:
    mode = record["policy"] = policy(root)
    if scope in enabled(mode):
        result["approval"] = record["approval"] = secrets.token_hex(8)


class ApprovalRequired(PermissionError):
    """The operation still needs approval under the current console policy."""


def check(root: Path, scope: str, record: dict) -> None:
    mode = policy(root)
    if mode != record.get("policy", "") or (scope in enabled(mode) and record.get("approved") is not True):
        raise ApprovalRequired("Требуется новое подтверждение через консоль.")


def summary(actor: int, record: dict, scope: str) -> str:
    request, saved = record["request"], record["confirm"]
    if scope == "admin-roles":
        text = f'{VERBS[request["op"]]} · ID {int(request["target"])}'
    elif scope == "archives":
        text = "восстановить " + str(request["kind"])
        for name, digest in request["hashes"].items():
            text += f"\n{name} SHA-256 {digest}"
    elif scope == "update-plans":
        plan = saved["plan"]
        text = f'обновить AZ Hub · {plan["branch"]} → {plan["target"]}'
        if "mirror" in plan:
            text += "\nНастроенное зеркало установки · версия не закреплена"
        else:
            text += f'\nРевизия {plan["sha"]}'
    elif scope == "base-plans":
        text = f'обновить код AntiZapret · ревизия {saved["revision"]}\nПлан SHA-256 {saved["stamp"]}'
    elif scope == "components" and request.get("action") == "doctor_fix":
        text = f'Доктор · исправление\n{saved["text"]}\nПлан SHA-256 {saved["digest"]}'
    elif scope == "components" and request.get("action") == "whatsapp":
        text = f'Звонки WhatsApp\n{saved["text"]}\nПлан SHA-256 {saved["digest"]}'
    elif scope == "components" and request.get("action") == "ingress":
        text = f'Ретранслятор и антисканер\n{saved["text"]}\nПлан SHA-256 {saved["digest"]}'
    elif scope == "components" and request.get("action") == "mt_selfmask":
        text = f'MTProxyL · Selfmask\n{saved["text"]}\nПлан SHA-256 {saved["digest"]}'
    elif scope == "components" and request.get("action") == "adopt_mtproxyl":
        text = f'подключить MTProxyL к AZ Hub\n{saved["text"]}\nПлан SHA-256 {saved["digest"]}'
    elif scope == "components" and str(request.get("action", "")).startswith("mt-"):
        text = f'MTProxyL · карточка {request["key"]}\n{saved["text"]}\nПлан SHA-256 {saved["digest"]}'
    elif scope == "components":
        text = (f'установить компонент {saved["kind"]} · параметры {ascii(saved["value"])}'
                f'\nПлан SHA-256 {saved["digest"]}')
    else:
        raise ValueError("Неизвестная операция.")
    return f"Telegram ID инициатора {actor} · {text}"


def cli(root: Path, action: str) -> None:
    if root == Path("/") and os.geteuid():
        raise PermissionError("Нужен root.")
    if action in ("status", "on", "off") or ":" in action:
        mode = policy(root) if action == "status" else configure(root, action)
        active = enabled(mode)
        print("Подтверждение в консоли " + ("включено" if active else "выключено"))
        for key, (alias, label) in SCOPES.items():
            print(f"  {label} ({alias}) · " + ("да" if key in active else "нет"))
        return
    mode = policy(root)
    if not enabled(mode) or not re.fullmatch("[0-9a-f]{16}", action):
        raise ValueError("Проверьте режим и номер запроса.")
    for scope in enabled(mode):
        folder = root / "run/az-hub" / scope
        if folder.is_symlink():
            raise PermissionError("Проверьте каталог запросов.")
        for path in folder.glob("[0-9]*"):
            if not path.name.isdecimal() or path.is_symlink():
                continue
            try:
                raw = path.read_bytes()
                record = json.loads(raw)
            except (FileNotFoundError, json.JSONDecodeError):
                continue
            if (record.get("approval") != action or record.get("approved")
                    or record.get("policy") != mode or record["deadline"] <= time.monotonic()):
                continue
            print(summary(int(path.name), record, scope))
            if input("Для разрешения введите номер запроса ещё раз · ").strip() != action:
                raise ValueError("Отменено.")
            # Never hold a service lock while waiting for the terminal.
            with path.with_suffix(".lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if raw != path.read_bytes() or policy(root) != mode or record["deadline"] <= time.monotonic():
                    raise ValueError("Запрос изменился или истёк.")
                store(path, json.dumps(dict(record, approved=True)))
            print("Разрешено один раз. Подтвердите действие в Telegram.")
            return
    raise ValueError("Запрос не найден, уже разрешён или истёк.")


def offer(root: Path) -> None:
    """Only for first interactive installs. A previously saved policy always wins."""
    import az_prompt
    if not az_prompt.interactive() or policy(root):
        return
    choice = az_prompt.menu(
        "Подтверждение действий из Telegram",
        {1: "Только роли и восстановление", 2: "Также обновления AZ Hub, AntiZapret и установка компонентов"},
        "Для выбранных действий потребуется доступ к консоли root по SSH.\n"
        "Проверка версий, обновление списков и локальные команды останутся доступны.\n"
        "Каждую категорию можно изменить позже через az-hub --approval.",
        default=0, exit_text="Оставить выключенным")
    if choice in (1, 2):
        configure(root, "legacy" if choice == 1 else "on", initial=True)


if __name__ == "__main__":
    import sys
    if sys.argv[1:] != ["--offer"] or os.geteuid():
        raise SystemExit(2)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    offer(Path("/"))
