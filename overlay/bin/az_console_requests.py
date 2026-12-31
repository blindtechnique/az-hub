"""Local owner view of the same access requests and private threads as Telegram."""
import http.client
import json
from pathlib import Path
import re
import time
from typing import Any

import az_bot_admin as admin
import az_bot_clients as portal
import az_bot_decisions as decisions
import az_bot_requests as requests
import az_bot_support as support
import az_console as ui
import az_paths
import az_template_menu

Data = dict[str, Any]
STATES = {"pending": "Ожидает решения", "running": "Выполняется", "review": "Нужна сверка",
          "done": "Выполнена", "declined": "Отклонена", "skipped": "Не применена",
          "cancelled": "Отменена клиентом", "expired": "Срок заявки истёк"}
CLOSE = {"decline": "Отклонить", "done": "Уже применено", "skip": "Не применено"}
DAYS = {"7": "7 дней", "30": "30 дней", "90": "90 дней", "0": "Бессрочно"}
THREAD = {"waiting": "Ожидает ответа", "answered": "Есть ответ", "closed": "Закрыто"}
HANDOFF = {"owner": "Передать владельцу", "super": "Передать суперадмину"}
STALE = "Данные изменились или действие недоступно. Проверьте результат в очереди. Повтора не будет."


def _pick(title: str, actions: dict[str, str], hint: str, back: str = "Назад", default: int = 1) -> str:
    n = ui.choose(title, list(actions.values()), hint, back, default=default)
    return list(actions)[n-1] if n else ""


def _summary(item: Data) -> str:
    who = item.get("name") or item.get("subject")
    return "\n".join(filter(None, [ui.clean(item["title"]), ui.clean(who) if who else "",
                                    f"Telegram ID · {item['uid']}", ui.when(item["created"])]))


def preview(data: Data) -> bool:
    plan, kind = data["plan"], data["kind"]
    lines = [_summary(data), ""]
    if kind == "new":
        lines.append(ui.clean(data["protocol"]) + " · " + DAYS[str(data["days"])])
        if data["days"]:
            lines.append("Временная карточка будет удалена через 3 дня после истечения срока.")
        lines.append("Карточка будет привязана к этому аккаунту Telegram.")
    elif kind == "lost":
        lines.extend([ui.clean(plan["title"]), "Будут отозваны ключи · " + ui.clean(", ".join(data["protocols"])),
                      "Ключи других устройств сохранятся. Новое устройство добавляется отдельно."])
    elif kind == "protocol":
        lines.append("Подключение появится на странице и в /my там, где включён доступ по карточке.")
    elif kind == "budget":
        lines += ["Новый лимит · " + ui.volume(plan["limit"]), "Использовано · " + ui.volume(plan["used"])]
        if plan.get("next_reset"):
            lines.append("Пополнение действует до " + ui.when(plan["next_reset"]))
    elif kind == "speed":
        lines.append("Новая скорость · " + ui.speed_label(plan))
        if plan.get("warning"):
            lines.append(ui.clean(plan["warning"]))
    else:
        lines.extend(map(ui.clean, plan.get("changes", [])))
        if plan["access"]["until"]:
            lines.append("Доступ до " + ui.when(plan["access"]["until"]))
        if plan.get("delete_at"):
            lines.append("Удаление без продления · " + ui.when(plan["delete_at"]))
        if plan.get("closed"):
            lines.append("Останутся другие ограничения доступа.")
        lines.extend(map(ui.clean, plan["warnings"]))
    lines.append("После подтверждения бот отправит уведомление о решении.")
    title = "Отозвать ключи устройства" if kind == "lost" else "Подтвердить изменение"
    return bool(ui.confirm(title, "\n".join(lines)))


def _post(root: Path, bot: int, data: Data) -> bool:
    """One bounded notification after commit, never during a transaction or on a test root."""
    if root != Path("/"):
        return False
    env = (az_paths.data(root / portal.CODE) / "bot.env").read_text()
    tokens = re.findall(r"(?m)^AWG_BOT_TOKEN=['\"]?([0-9]+:[\w-]+)['\"]?$", env)
    portal.require(len(tokens) == 1 and tokens[0].startswith(f"{bot}:"))
    conn = http.client.HTTPSConnection("api.telegram.org", timeout=4)
    try:
        conn.request("POST", "/bot" + tokens[0] + "/sendMessage", json.dumps(data).encode(),
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        return response.status == 200 and json.loads(response.read(65536)).get("ok") is True
    finally:
        conn.close()


class Inbox:
    """Immutable principal for both inboxes. Never take a Telegram actor from input."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.session = decisions.console_session(root)
        self.owner, self.bot, _ = self.session

    def check(self) -> None:
        portal.require(decisions.console_session(self.root) == self.session)

    def request(self, op: str, key: str, arg: str = "") -> Data:
        self.check()
        data = requests.respond(self.root, self.owner, op, [self.bot, key, arg], console=True)
        if op == "item":
            data.update(bot=self.bot, session=self.session)
        return data

    def thread(self, op: str, key: str, arg: str = "") -> Data:
        self.check()
        return support.respond(self.root, self.owner, op, [self.bot, key, arg], admin.roster, console=True)

    def notify(self, result: Data, op: str = "") -> str:
        # Never pass free text, credentials, names or even the reply to sendMessage.
        rid = result["id"]
        recipients = result["notify"] if op else [result["notify"]]
        sent = True
        for uid in recipients:
            try:
                self.check()
                payload: Data = dict(chat_id=uid, protect_content=True)
                if op:
                    client = op in ("reply", "close")
                    view = "view" if client else "read"
                    current = support.respond(self.root, uid, view, [self.bot, rid, ""], admin.roster)
                    portal.require(current["version"] == result["version"])
                    label = {"reply": "Администратор ответил", "close": "Обращение закрыто"}.get(
                        op, "Вам передано обращение")
                    callback = ("mine:s:view:" if client else "rq:s:read:") + rid
                    payload.update(text=f"{label} · №{rid[:6]}",
                                   reply_markup=dict(inline_keyboard=[[dict(text="Открыть обращение",
                                                                            callback_data=callback)]]))
                else:
                    current = requests.respond(self.root, uid, "result", [self.bot, rid, ""])
                    portal.require(current["state"] == result["state"])
                    label = STATES[current["state"]]
                    if current["kind"] == "lost" and current["state"] == "done":
                        label = "Ключи отозваны. Новые ключи администратор выдаст отдельно."
                    payload.update(text=f"Заявка №{rid[:6]} · {ui.clean(current['title'])}\n{label}\nПроверить доступ · /my")
                self.check()
                if not _post(self.root, self.bot, payload):
                    sent = False
            except (*ui.ERRORS, http.client.HTTPException, AttributeError, KeyError, TypeError):
                sent = False
        return "" if sent else "\nРешение сохранено. Доставка уведомления не подтверждена."

    def decide(self, item: Data, action: str) -> Data | None:
        rid = item["id"]
        if action in CLOSE:
            if not ui.approve(CLOSE[action] + " · №" + rid[:6], [
                    _summary(item), "Только закрыть заявку и уведомить клиента. Профиль не изменится."]):
                return None
            return self.request(action, rid, item["revision"])
        if action == "template":
            key = az_template_menu.console(self.root, request=item)
            if not key:
                return None
            return dict(id=rid, card=key, state="done", notify=item["uid"], issued=True)
        selection = ""
        if action != "apply":
            svc = action.removeprefix("protocol:")
            term = _pick("Срок доступа", DAYS, _summary(item) + "\n" + ui.clean(item["protocols"][svc]))
            if not term:
                return None
            selection = svc + "." + term
        return decisions.console_apply(self.root, item, selection, preview)

    def access(self, rid: str) -> str:
        while True:
            item = self.request("item", rid)
            status = item["state"]
            lines = [_summary(item), STATES[status]]
            actions = {}
            if item.get("card") and item.get("name"):
                actions["card"] = "Карточка клиента"
            if item["uid"] == self.owner:
                lines.append("Свою заявку должен рассмотреть другой администратор.")
            elif status == "pending":
                if not item["valid"]:
                    lines.append("Данные изменились. Попросите клиента отправить новую заявку.")
                elif item["kind"] == "new":
                    lines.append("Сверьте Telegram ID. Выберите шаблон или первый протокол.")
                    actions["template"] = "По шаблону"
                    actions.update({"protocol:" + k: v for k, v in item["protocols"].items()})
                else:
                    actions["apply"] = "Проверить отзыв" if item["kind"] == "lost" else "Проверить изменение"
                actions["decline"] = CLOSE["decline"]
            elif status == "review":
                lines.append("Сверьте карточку и журнал. Решение только закроет заявку без повторного выполнения.")
                actions.update({op: CLOSE[op] for op in ("done", "skip")})
            actions["refresh"] = "Обновить"
            choice = _pick("Заявка №" + rid[:6], actions, "\n".join(lines), "К заявкам")
            if not choice:
                return ""
            if choice == "refresh":
                continue
            self.check()
            if choice == "card":
                ui.card_menu(self.root, item["card"])
                continue
            result = self.decide(item, choice)
            if not result:
                continue
            note = f"Заявка №{rid[:6]} · " + STATES[result["state"]] + self.notify(result)
            if result.get("issued") or result.get("revoked"):
                hint = ("Ключи потерянного устройства отозваны. Замену добавьте в «Устройствах»."
                        if result.get("revoked") else "Проверьте «Выдать доступ» в карточке клиента.")
                if ui.choose("Заявка выполнена", ["Карточка клиента"], note + "\n" + hint, "К заявкам"):
                    self.check()
                    ui.card_menu(self.root, result["card"])
            return note

    def conversation(self, rid: str) -> str:
        page, note = 0, ""
        while True:
            view = self.thread("read", rid + (f".{page}" if page else ""))
            title = f"Обращение №{rid[:6]} · " + ui.clean(view["name"])
            lines = [THREAD[view["state"]]]
            actions: dict[str, str] = {}
            if not view["assigned"]:
                lines.append("Переписка откроется после принятия обращения.")
                actions["take"] = "Взять в работу"
            else:
                for msg in view["messages"]:
                    author = "Администратор" if msg["staff"] else "Клиент"
                    lines.extend(["", author + " · " + ui.when(msg["created"])])
                    lines.extend("  " + ui.clean(line) for line in msg["body"].splitlines())
                if view["more"]:
                    actions["earlier"] = "Раньше"
                if page:
                    actions["later"] = "Позже"
                elif view["state"] != "closed":
                    if view["state"] == "waiting":
                        actions["reply"] = "Ответить"
                        actions.update({op: HANDOFF[op] for op in view["transfers"]})
                    actions["close"] = "Закрыть обращение"
            actions["refresh"] = "Обновить"
            op = _pick(title, actions, "\n".join(lines + [note]), "К обращениям")
            note = ""
            if not op:
                return ""
            if op in ("earlier", "later"):
                page += 1 if op == "earlier" else -1
                continue
            if op == "refresh":
                continue
            arg = view["revision"]
            if op == "reply":
                started = time.monotonic()
                body = input("  Ответ клиенту · пустая строка отменит ввод › ").strip()
                if not body:
                    continue
                arg += "." + body
                try:
                    support.validate(op, [self.bot, rid, arg])
                except PermissionError:
                    note = "Введите до 600 символов без команд и управляющих знаков."
                    continue
                if time.monotonic() - started >= 300:
                    note = "Время ввода истекло. Ответ не отправлен."
                    continue
                if not ui.approve("Отправить ответ", [title, ui.clean(body)]):
                    continue
            elif op != "take" and not ui.approve(actions[op], [title, "Бот отправит уведомление без текста переписки."]):
                continue
            result = self.thread(op, rid, arg)
            if op == "take":
                continue
            note = ("Ответ сохранён." if op == "reply" else "Обращение закрыто." if op == "close"
                    else "Обращение передано.") + self.notify(result, op)
            if op != "reply":
                return note

    def queue(self, *, threads: bool = False) -> None:
        page, pos, note = 0, 1, ""
        title = "Обращения клиентов" if threads else "Заявки"
        while True:
            if threads:
                data = self.thread("list", str(page))
            elif (self.root / "var/lib/az-hub-requests/requests.db").is_file():
                data = self.request("list", str(page))
            else:
                self.check()
                data = dict(items=[], more=False)
            if page and not data["items"]:
                page -= 1
                continue
            actions: dict[str, str] = {} if threads else {"threads": "Обращения клиентов"}
            for row in data["items"]:
                if threads:
                    status = THREAD[row["state"]] if row["mine"] else "Новое"
                    label = ui.clean(row["name"])
                else:
                    status = STATES[row["state"]]
                    label = f"{row['uid']} · " + ui.clean(row["title"])
                actions[row["id"]] = f"№{row['id'][:6]} · {label} · {status}"
            if page:
                actions["prev"] = "Предыдущая страница"
            if data["more"]:
                actions["next"] = "Следующая страница"
            actions["refresh"] = "Обновить"
            hint = note
            if not data["items"]:
                hint += "\nНет доступных обращений." if threads else "\nНет открытых заявок."
            selected = _pick(f"{title} · стр. {page+1}", actions, hint.strip(),
                             "К заявкам" if threads else "Главное меню", min(pos, len(actions)))
            if not selected:
                return
            pos, note = list(actions).index(selected) + 1, ""
            if selected == "threads":
                self.queue(threads=True)
            elif selected in ("prev", "next"):
                page += 1 if selected == "next" else -1
                pos = 1
            elif selected != "refresh":
                try:
                    note = self.conversation(selected) if threads else self.access(selected)
                except (*ui.ERRORS, KeyError, ImportError):
                    note = STALE


def menu(root: Path) -> None:
    try:
        Inbox(root).queue()
    except (*ui.ERRORS, KeyError, ImportError):
        raise ValueError("Проверьте клиентское меню и права владельца. Откройте заявки заново.") from None
