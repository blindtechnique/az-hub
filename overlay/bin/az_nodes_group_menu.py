"""One owner workflow shared by the console and Telegram."""
from __future__ import annotations

import time
from typing import Any, TYPE_CHECKING

import az_nodes as nodes
import az_nodes_admin as admin
import az_nodes_groups as groups
import az_recovery_control as recovery
import az_reserve as reserve

if TYPE_CHECKING:
    from az_nodes_menu import Panel

Record = dict[str, Any]
PAGE = 6


class Groups:
    p: Panel

    def name(self, server: str) -> str:
        return self.p.items[server]["name"]

    def pair_name(self, src: str, dst: str) -> str:
        return self.name(src) + " → " + self.name(dst)

    def candidates(self) -> list[str]:
        p = self.p
        return [s for s in p.scope.visible if not p.items[s]["observe"] and not p.items[s]["primary"]
                and not nodes.quarantined(p.root, s)]

    def reserves(self) -> list[str]:
        p = self.p
        nodes.require(p.scope.owner)
        lines = ["Резервирование"]
        rows = list(recovery.jobs(p.root).values())
        for dst in p.scope.visible:
            src = p.items[dst]["primary"]
            if not src or src not in p.scope.visible:
                continue
            pair = [r for r in rows if r["route"]["source"] == src and r["route"]["destination"] == dst
                    and r["phase"] != "revoked"]
            count = sum(recovery.fresh(r, time.time()) for r in pair)
            if any(nodes.quarantined(p.root, s) for s in (src, dst)):
                note = "прежний узел изолирован"
            elif not all(p.observed.get(s) for s in (src, dst)):
                note = "нет связи с парой"
            elif not pair:
                note = "копий нет"
            else:
                note = f"свежих копий {count} из {len(pair)}"
            lines.append(self.pair_name(src, dst) + " · " + note)
            p.button(self.name(dst) + " · резерв для " + self.name(src), "group", src, dst)
        if len(lines) == 1:
            lines.append("Резерв пока не назначен. Выберите основной сервер и резерв из уже подключённых VPS.")
        candidates = self.candidates()
        if len(candidates) >= 2 and any(not nodes.links(p.data, s) for s in candidates):
            p.button("Создать группу", "assign")
        if len(p.items) < nodes.MAX_NODES:
            p.button("Подключить новый VPS", "invite")
        p.button("Назад", "home")
        return [*lines, "Потеря связи сама по себе не переключает доступ."]

    def assign(self, src: str = "") -> list[str]:
        p = self.p
        nodes.require(p.scope.owner)
        candidates = self.candidates()
        for key in candidates:
            if src:
                if key != src and not nodes.links(p.data, key):
                    p.button(self.name(key), "configure", src, key)
            elif any(s != key and not nodes.links(p.data, s) for s in candidates):
                p.button(self.name(key), "assign", key)
        p.button("Назад", "assign" if src else "reserves")
        return ["Выберите резерв для " + self.name(src) if src else "Выберите основной сервер",
                "Подойдут только доверенные совместимые VPS. Действующие клиенты останутся на своих серверах."]

    def group(self, src: str, dst: str, check: bool = False, page: int = 0) -> list[str]:
        p = self.p
        pair = p.items[dst]
        nodes.require(p.scope.owner and pair["primary"] == src)
        lines = ["Резерв для " + self.name(src) + " · " + self.name(dst),
                 "Новые клиенты · " + ("с резервом" if pair["inherit"] else "по выбору"),
                 "Второй адрес в выдаче · " + (pair["dial"] or "выключен")]
        fenced = any(nodes.quarantined(p.root, s) for s in (src, dst))
        pair_jobs = [r for r in groups.members(p.root, dst) if r["route"]["source"] == src]
        if check and not fenced:
            for server in (src, dst):
                p.observe(server)
            try:
                status = groups.probe(p.root, p.data, src, dst)
                lines.append(status["reason"] or "Приём копий разрешён. Совместимость проверяется для каждой карточки.")
                if status["ready"] and pair_jobs:
                    batch = pair_jobs[page*PAGE:(page+1)*PAGE]
                    checks = recovery.inspect_pair(p.root, p.data, p.scope, src, dst, batch)
                    labels = {r["client"]: r["label"] for r in (p.observed[src] or {}).get("cards", [])}
                    lines.append("Сверка с основным VPS · изменений не вносили")
                    for job, ok in zip(batch, checks, strict=True):
                        name = labels.get(job["route"]["client"]) or job["key"][:8]
                        lines.append(name + (" · совпадает" if ok else " · проверьте копию"))
                    if len(pair_jobs) > (page+1)*PAGE:
                        p.button("Проверить следующие", "group", src, dst, True, page+1)
            except (OSError, ValueError):
                lines.append("Связь или приём не подтверждены. Проверьте службы и незавершённые переносы.")
        if not check or not pair_jobs:
            lines.extend(recovery.notes(p.root, dst) or ["Нет подтверждённых аварийных копий."])
        if fenced:
            lines.append("Прежний сервер изолирован. Восстановление требует подтверждения по каждой карточке.")
        else:
            p.button("Проверить готовность", "group", src, dst, True)
            if all(p.observed.get(s) for s in (src, dst)):
                p.button("Настроить", "configure", src, dst)
                p.button("Защитить клиентов", "group_cards", src, dst, False, 0)
                p.button("Переключить сервер", "group_cards", src, dst, True, 0)
                if p.observed[dst].get("cards") or p.observed[dst].get("count"):
                    p.button("Вернуть на основной", "group_cards", dst, src, True, 0)
                if not pair_jobs:
                    p.button("Снять назначение резерва", "save_group", src, dst, False, "", True)
            else:
                lines.append("Нет связи с парой. Переключение возможно только с подтверждением изоляции и итоговых данных.")
        if pair_jobs:
            p.button("Аварийные копии", "copies", dst, 0)
        p.button("Назад", "reserves")
        return lines

    def configure(self, src: str, dst: str, inherit: bool | None = None, dial: str | None = None) -> list[str]:
        p = self.p
        groups.owner(p.root, p.data, p.scope)
        status = groups.probe(p.root, p.data, src, dst)
        current = p.items[dst]
        lines = ["Настроить · " + self.pair_name(src, dst)]
        if status["ready"]:
            if inherit is None:
                inherit = current["inherit"] if current["primary"] else not groups.default(p.data, src)
            if dial is None:
                dial = current["dial"]
            p.button(("☑ " if inherit else "☐ ") + "Резерв для новых клиентов", "configure", src, dst, not inherit, dial)
            if status["address"]:
                p.button(("☑ " if dial else "☐ ") + "Второй адрес OpenVPN и VLESS", "configure",
                         src, dst, inherit, "" if dial else status["address"])
                lines.append("Второй адрес добавляется по подтверждению при защите карточки. Обновите подписку или скачайте .ovpn заново.")
                if dial:
                    lines.append("При выборе «Авто» приложение проверяет входы каждые 15 секунд и расходует трафик.")
            else:
                lines.append("Второй адрес недоступен. Нужен один публичный IP резерва и управление основным VPS.")
        else:
            inherit, dial = False, ""
            lines.extend([status["reason"], "Пока возможны только проверка совместимости и плановый перенос."])
        if not current["primary"] or (inherit, dial) != (current["inherit"], current["dial"]):
            p.button("Продолжить", "save_group", src, dst, inherit, dial, False)
        if current["primary"]:
            p.button("Назад", "group", src, dst)
        else:
            p.button("Назад", "assign", src)
        return lines

    def save_group(self, src: str, dst: str, inherit: bool, dial: str, unlink: bool,
                   expires: float = 0) -> list[str]:
        p = self.p
        if not expires:
            lines = [self.pair_name(src, dst), "Действующие карточки, права и ссылки сохранятся."]
            if unlink:
                lines.append("VPS станет самостоятельным. Новые копии на нём создаваться не будут.")
            else:
                lines.append("Резерв получит ключи, привязки и расход только выбранных карточек. VPN на нём не включится автоматически.")
                lines.append("Новые клиенты · " + ("с резервом по умолчанию" if inherit else "резерв по выбору"))
                old = groups.default(p.data, src)
                if inherit and old and dst != old:
                    lines.append("Прежний выбор для новых клиентов · " + self.name(old))
                if dial:
                    lines.append("Адрес для клиентов · " + dial + ". Проверьте, что этот адрес принадлежит резерву.")
            p.button("Подтвердить", "save_group", src, dst, inherit, dial, unlink, time.monotonic() + 120)
            p.button("Отмена", "reserves")
            return lines
        nodes.require(time.monotonic() < expires)
        groups.configure(p.root, p.data, p.scope, src, dst, inherit, dial, unlink=unlink)
        p.reload()
        p.button("К резервированию", "reserves")
        return ["Назначение снято." if unlink else "Настройки сохранены. Существующие карточки не менялись."]

    def group_cards(self, src: str, dst: str, switch: bool, page: int) -> list[str]:
        p = self.p
        reserve.permission(p.root, p.data, p.scope, src, dst)
        if not page:
            p.observe(src)
        rows = sorted((p.observed[src] or {}).get("cards", []), key=lambda r: r["label"].casefold())
        jobs = recovery.jobs(p.root)
        lines = [self.pair_name(src, dst), "Выберите карточку для переключения. До подтверждения доступ остаётся на месте."
                 if switch else "Выберите карточку. Вторая активная учётная запись не создаётся."]
        if not rows:
            lines.append("Нет доступных карточек." if p.observed[src] else "Нет ответа от основного VPS.")
        for row in rows[page * PAGE:(page + 1) * PAGE]:
            title = row["label"] or row["key"][:8]
            job = jobs.get(row["client"])
            if p.duplicate(src, row["client"]):
                lines.append(title + " · повтор ID")
            elif not row["movable"]:
                lines.append(title + " · проверьте состав профилей")
            elif switch:
                p.button(title, "plan", src, page, dst, row)
            elif job and job["route"]["destination"] != dst:
                lines.append(title + " · уже назначен другой резерв")
            else:
                label = "защищён" if job and recovery.fresh(job, time.time()) else "нужна сверка" if job else "без копии"
                p.button(title + " · " + label, "protection", src, dst, row)
        if page:
            p.button("Предыдущая страница", "group_cards", src, dst, switch, page - 1)
        if (page + 1) * PAGE < len(rows):
            p.button("Следующая страница", "group_cards", src, dst, switch, page + 1)
        a, b = (dst, src) if p.items[src]["primary"] else (src, dst)
        p.button("Назад", "group", a, b)
        return lines

    def protection(self, src: str, dst: str, row: Record) -> list[str]:
        p = self.p
        reserve.permission(p.root, p.data, p.scope, src, dst)
        job = recovery.jobs(p.root).get(row["client"])
        lines = [row["label"] or row["key"][:8], self.pair_name(src, dst)]
        if job:
            nodes.require(job["route"]["destination"] == dst)
            if job["phase"] in ("active", "activating", "revoked", "releasing"):
                if job["phase"] == "releasing":
                    p.button("Завершить отключение", "stop_copy", job)
                p.button("Назад", "group", src, dst)
                return lines + ["Проверьте состояние копии перед продолжением."]
        status = groups.probe(p.root, p.data, src, dst)
        if status["ready"]:
            lines.extend(["Зашифрованная копия включает ключи, привязки, права, квоту и трафик.",
                          "Сверка каждые две минуты. Переключение подтверждается отдельно."])
            dial = p.items[dst]["dial"]
            reset = bool(job and not dial and admin.permitted(p.root, p.data, p.scope, src))
            if dial:
                nodes.require(status["address"] == dial)
                lines.append("Второй адрес для будущих загрузок OpenVPN и подписок VLESS · " + dial)
            elif reset:
                lines.append("Второй адрес этой пары, если он добавлен, исчезнет из новых загрузок. Ручные точки сохранятся.")
            p.button("Синхронизировать" if job else "Включить защиту", "start_copy", src, dst, row,
                     dial, reset, time.monotonic() + 120)
        else:
            lines.append(status["reason"])
        if job and job["phase"] in ("pending", "sealed", "blocked"):
            p.button("Отключить резервирование", "stop_copy", job)
        p.button("Назад", "group", src, dst)
        return lines

    def openvpn_step(self, src: str, dst: str, row: Record) -> str:
        self.p.button("Подготовить OpenVPN", "prepare_ovpn", src, dst, row["key"], row["client"])
        return ("На " + self.name(dst) + " сначала запретите вход по этому сертификату OpenVPN. "
                "При общей CA изолируйте приёмник до подготовки. Основной доступ сохранён. "
                "После подтверждения вернитесь к защите карточки.")

    def prepare_ovpn(self, src: str, dst: str, key: str, client: str) -> list[str]:
        p = self.p
        decision = reserve.preview(p.root, p.data, p.scope, src, dst, key=key, client=client)
        if ("reserve" not in decision.actions or decision.plan["source"] != src
                or decision.plan["destination"] != dst):
            p.button("К группе", "group", src, dst)
            return ["Состояние изменилось. Проверьте готовность резерва."]
        return p.ask(src, 0, decision, "reserve")

    def start_copy(self, src: str, dst: str, row: Record, dial: str, reset: bool, expires: float) -> list[str]:
        p = self.p
        nodes.require(time.monotonic() < expires)
        p.button("К группе", "group", src, dst)
        try:
            published = groups.protect(p.root, p.data, p.scope, src, dst, row["client"], row["key"],
                                       dial=dial, reset_dial=reset)
        except (ValueError, KeyError, OSError) as exc:
            if reserve.needs_openvpn(exc):
                return [self.openvpn_step(src, dst, row)]
            return ["Синхронизация не подтверждена. Проверьте совместимость профилей и состояние копии. Основной доступ сохранён."]
        return ["Копия сохранена и проверена. Активен только основной доступ.",
                "Второй адрес добавлен в выдачу." if published else
                "Второй адрес этой пары выключен." if reset else "Адреса выдачи не менялись."]

    def stop_copy(self, selected: Record, expires: float = 0) -> list[str]:
        p = self.p
        route = selected["route"]
        src, dst = route["source"], route["destination"]
        if not expires:
            p.button("Подтвердить отключение", "stop_copy", selected, time.monotonic() + 120)
            p.button("Отмена", "group", src, dst)
            return [self.pair_name(src, dst), "Удалится только неактивная аварийная копия этой карточки.",
                    "Второй адрес резерва исчезнет из новых загрузок. Уже скачанные файлы останутся на устройствах.",
                    "Рабочие профили, ссылки, права и расход сохранятся."]
        nodes.require(time.monotonic() < expires)
        groups.release(p.root, p.data, p.scope, selected)
        p.button("К группе", "group", src, dst)
        return ["Резервирование карточки отключено. Основной доступ сохранён."]

    def forget(self, server: str, lines: list[str] | None = None, expires: float = 0) -> list[str]:
        p = self.p
        if lines is None:
            try:
                lines = groups.removal(p.root, p.data, p.scope, server)
            except groups.RemovalBlocked as exc:
                p.button("Назад", "node", server, 0)
                return [str(exc)]
            p.button("Подтвердить удаление", "forget", server, lines, time.monotonic() + 120)
            p.button("Отмена", "node", server, 0)
            return lines
        nodes.require(time.monotonic() < expires)
        clean = groups.remove(p.root, p.data, p.scope, server, lines)
        p.reload()
        p.button("К сводке", "home")
        return ["Сервер удалён из управления. VPN и карточки сохранены."] + (
            [] if clean else ["Отзыв ключа не подтверждён. На VPN проверьте az-hub --nodes → Отключить управление и запись SSH этой пары."])
