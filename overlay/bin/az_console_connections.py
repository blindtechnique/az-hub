"""Connection matrix for the SSH client card. Drafts never touch the registry."""
from pathlib import Path
import shutil

import az_clients as hub
import az_console as ui
from az_connections import MODES
from az_console_card import add_profile, apply, fresh, profiles
from az_identity import Record

Cell = tuple[str, str]


def summary(rows: list[Record]) -> list[str]:
    if not rows:
        return []
    labels = [ui.clean(row["label"]) for row in rows]
    width = max(map(len, labels))
    narrow = width + 28 > shutil.get_terminal_size((80, 24)).columns
    names = ("AZ", "VPN") if narrow else MODES.values()
    lines = [" " * width + "   " + "   ".join(names)]
    marks = {None: "—", True: "✓", False: "×"} if narrow else {None: "—", True: "вкл.", False: "выкл."}
    for row, label in zip(rows, labels):
        cells = (marks[row[mode]].center(len(title)) for mode, title in zip(MODES, names))
        lines.append((label.ljust(width) + "   " + "   ".join(cells)).rstrip())
    return lines


def preview(root: Path, card: Record, changes: dict[Cell, bool]) -> bool:
    edits = ",".join(f"{protocol}.{mode}.{'on' if on else 'off'}"
                     for (protocol, mode), on in changes.items())
    arg = f"matrix:{card['connections']['revision']}:{edits}"
    plan = hub.request(root, "access", card["id"], arg)
    if not plan.get("changes"):
        raise ValueError("Состав подключений изменился. Откройте карточку заново.")
    lines = [ui.clean(line) for line in plan["changes"]]
    lines += ["Права действуют на всех устройствах клиента.",
              "Ключи, ссылки, сроки и квоты сохранятся."]
    if card.get("follows_card"):
        lines.append("Права изменятся и на странице подключения у всех, у кого есть ссылка.")
    if not all(changes.values()):
        lines.append("Старые конфиги отключённых подключений перестанут передавать трафик.")
    if any(p == "vless" and not on for (p, _), on in changes.items()):
        lines.append("Текущие соединения VLESS будут закрыты." if plan["selective_disconnect"] else
                     "Открытые соединения VLESS могут сохраниться до разрыва.")
    if any(changes.values()):
        lines.append("Прежние ключи включённых подключений снова заработают в пределах доступа.")
    if plan["closed"]:
        lines.append("Общая блокировка сохранится.")
    if plan["missing"]:
        lines.append("Часть профилей отсутствует. Проверьте применение.")
    lines.extend(ui.clean(w) for w in plan["warnings"])
    lines.append("После применения обновите подписку.")
    return bool(apply(root, card, "access", arg, "Подключения · " + card["name"], lines, plan))


def select(card: Record, draft: dict[Cell, bool], changes: dict[Cell, bool],
           pos: int, note: str) -> tuple[int, Cell]:
    cells: dict[Cell, str] = {}
    colors = {}
    hints = ["✓ разрешено   × выключено   + добавить профиль"]
    for row in card["connections"]["rows"]:
        for mode in MODES:
            cell = (row["id"], mode)
            mark = "+" if cell not in draft else "✓" if draft[cell] else "×"
            cells[cell] = mark + " " + ui.clean(row["label"]) + (" *" if cell in changes else "")
            colors[len(cells)] = "36" if cell in changes else {"✓": "32", "×": "33", "+": "2"}[mark]
    pairs = len(cells) // 2
    for mode, label in MODES.items():
        values = [on for (_, m), on in draft.items() if m == mode]
        if len(values) > 1:
            cells["*", mode] = ("Отключить все · " if all(values) else "Включить все · ") + label
    toggles = range(1, len(cells) + 1)
    if changes:
        hints.append("* Черновик. Изменения вступят в силу после подтверждения.")
        cells["review", ""] = f"Проверить изменения · {len(changes)}"
        cells["reset", ""] = "Отменить изменения"
    else:
        cells["profiles", ""] = "Профили и файлы"
        if not card["missing"] and not hub.closed(card):
            cells["add", ""] = "Добавить протокол"
    if hub.closed(card):
        hints.append("Действует общая блокировка.")
    if card.get("access_warning"):
        hints.append(ui.clean(card["access_warning"]))
    if note:
        hints.append(note)
    pos = ui.choose("Подключения · " + card["name"], list(cells.values()), "\n".join(hints),
                    "Отмена · к карточке" if changes else "К карточке", default=pos,
                    paired=(pairs, *MODES.values()), colors=colors, toggles=toggles)
    return pos, list(cells)[pos - 1] if pos else ("", "")


def edit(root: Path, card: Record) -> str | None:
    pos, note = 1, ""
    while True:
        rows = card["connections"]["rows"]
        original = {(r["id"], m): r[m] for r in rows for m in MODES if r[m] is not None}
        draft = original.copy()
        while True:
            changes = {key: on for key, on in draft.items() if on != original[key]}
            pos, cell = select(card, draft, changes, pos, note)
            if not pos:
                return None
            note = ""
            action, mode = cell
            if action == "*":
                column = [key for key in draft if key[1] == mode]
                on = not all(draft[key] for key in column)
                draft.update(dict.fromkeys(column, on))
                continue
            if cell in draft:
                draft[cell] = not draft[cell]
                continue
            if mode:
                if changes:
                    note = "Перед добавлением профиля сохраните или отмените изменения."
                    continue
                service = hub.service({"source": action + ("/antizapret" if mode == "az" else "/vpn")})
                note = add_profile(root, fresh(root, card), service_only=service)
                break
            if action == "reset":
                draft = original.copy()
                pos = 1
                continue
            if action == "review":
                if not preview(root, card, changes):
                    continue
                note = "Сохранено. Проверьте применение после синхронизации."
                pos = 1
            elif action == "profiles":
                deleted = profiles(root, card["id"], back="К подключениям")
                if deleted:
                    return deleted
                pos = 1
            elif action == "add":
                note = add_profile(root, fresh(root, card))
            break
        card = hub.request(root, "show", card["id"])
