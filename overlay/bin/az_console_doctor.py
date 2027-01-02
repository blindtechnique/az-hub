"""Interactive Doctor. The existing awg-doctor CLI stays independently usable."""
import subprocess
import time

import az_audit
import az_clients
import az_console as ui
import az_diagnosis as doctor
import az_diagnosis_repair as repair


def pick(title, options, start=0):
    page = start
    while True:
        batch = options[10 * page:10 * page + 10]
        rows = [r["title"] for r in batch]
        if 10 * (page + 1) < len(options):
            rows.append("Следующая страница")
        if page:
            rows.append("Предыдущая страница")
        index = ui.choose(title + f" · стр. {page + 1}", rows, "" if options else "Нет доступных подключений.")
        if not index:
            return None, page
        if index <= len(batch):
            return batch[index - 1], page
        page += 1 if rows[index - 1] == "Следующая страница" else -1


def fix(root, item):
    started = time.monotonic()
    plan = repair.preview(root, item)
    if not ui.approve("Завершить проверку" if plan.get("finish") else "Запустить службу · предпросмотр", plan["text"].splitlines()):
        return "Отменено. Изменений нет."

    def authorize():
        if time.monotonic() - started >= 120:
            raise doctor.Refused("План устарел. Повторите диагностику.")

    with az_audit.console(root, "doctor_fix", value=repair.UNITS[item]):
        return repair.apply(root, item, plan["digest"], authorize)["text"]


def services(root):
    while True:
        result = repair.services(root)
        hint = result["text"]
        options = result["options"]
        rows = [("Завершить проверку · " if opt.get("finish") else "План запуска · ") + opt["title"] for opt in options]
        index = ui.choose("Службы сервера", rows + ["Проверить ещё раз"], hint)
        if not index:
            return
        if index <= len(options):
            try:
                message = fix(root, options[index - 1]["fix"])
            except doctor.Refused as exc:
                message = str(exc)
            print(message)
            input("\n  Enter · Службы сервера ")


def report(root, fields):
    if fields["case"] in ("site", "address"):
        value = input("  Только домен или IP без ссылки и ключей · Enter для отмены › ").strip()
        if not value:
            return
        result = doctor.diagnosis(root, dict(fields, target=value))
    else:
        result = doctor.diagnosis(root, fields)
    with ui.menu_screen(scroll=True):
        print("\n" + "\n".join(ui.clean(line) for line in result["text"].splitlines()))
        input("\n  Enter · Назад ")


def guided(root, case):
    clients = [dict(key=r["id"], title=r["name"]) for r in az_clients.request(root, "list")["clients"]
               if r.get("profiles")]
    page = 0
    while True:
        client, page = pick(doctor.CASES[case] + " · клиент", clients, page)
        if not client:
            return
        key = client["key"]
        profiles = doctor.profiles(root, key)
        part = 0
        while True:
            profile, part = pick(profiles["name"] + " · профиль и режим", profiles["options"], part)
            if not profile:
                break
            try:
                report(root, dict(key=key, ref=profile["ref"], mode=profile["mode"], case=case))
            except doctor.Refused as exc:
                print(str(exc))
                input("\n  Enter · Назад ")


def ip_change(root, op="ip_change"):
    page = 0
    while True:
        result = doctor.read(root, dict(op=op, page=page))
        buttons = {}
        if result["more"]:
            buttons[1] = "Следующие"
        if page:
            buttons[2] = "Предыдущие"
        if op == "doctor_network":
            buttons[3] = "Обновить"
        with ui.menu_screen(scroll=True):
            print("\n" + "\n".join(ui.clean(line) for line in result["text"].splitlines()))
            moves = [f"{i} · {title}" for i, title in buttons.items()]
            pick = input("\n  " + "    ".join([*moves, "Enter · Назад › "])).strip()
        if pick not in {str(n) for n in buttons}:
            return
        page = 0 if pick == "3" else page + (1 if pick == "1" else -1)


def connections(root):
    cases = list(doctor.CASES)
    while True:
        index = ui.choose("Проверить подключение", [doctor.CASES[k] for k in cases],
                          "Выберите вопрос для конкретного профиля клиента.")
        if not index:
            return
        guided(root, cases[index - 1])


def system_report(root, calls):
    while True:
        result = doctor.read(root, dict(op="doctor_calls" if calls else "doctor_reboot"))
        with ui.menu_screen(scroll=True):
            print("\n" + "\n".join(ui.clean(line) for line in result["text"].splitlines()))
            other = "Готовность к перезагрузке" if calls else "Звонки WhatsApp"
            answer = input("  1 · Проверить ещё раз   2 · " + other + "   Enter · Назад › ").strip()
        if answer == "2":
            calls = not calls
        elif answer != "1":
            return


def review(root, op="doctor_operations"):
    while True:
        result = doctor.read(root, dict(op=op))
        with ui.menu_screen(scroll=True):
            print("\n".join(ui.clean(line) for line in result["text"].splitlines()))
            pick = input("\n  1 · Обновить   2 · Службы сервера   Enter · Назад › ").strip()
        if pick == "2":
            services(root)
        elif pick != "1":
            return


def compare(root):
    while True:
        choice = ui.choose("Сравнить два VPS", ["Создать снимок", "Вставить снимок"],
                           "Создайте снимок на исходном VPS и вставьте его на целевом. Настройки не изменятся.")
        if not choice:
            return
        request = dict(op="doctor_snapshot")
        if choice == 2:
            token = input("  Только строка AZD1 с исходного VPS · Enter для отмены › ").strip()
            if not token:
                continue
            request = dict(op="doctor_compare", snapshot=token)
        try:
            result = doctor.read(root, request)
        except doctor.Refused as exc:
            result = dict(text=str(exc))
        with ui.menu_screen(scroll=True):
            print("\n".join(ui.clean(line) for line in result["text"].splitlines()))
            if result.get("snapshot"):
                print("\n" + result["snapshot"])
            input("\n  Enter · Назад ")


def menu(root):
    while True:
        choice = ui.choose("Доктор", ["Общая диагностика", "Службы сервера",
                                      "Проверить подключение", "Смена IP сервера",
                                      "Готовность к перезагрузке", "Звонки WhatsApp",
                                      "DNS и конфликты", "Сравнить два VPS", "Операции и восстановление",
                                      "Нагрузка сервера", "Готовность резерва"],
                           "В разделе «Службы сервера» можно запустить остановленную службу после подтверждения.")
        if not choice:
            return
        try:
            if choice == 1:
                with ui.menu_screen(scroll=True):
                    subprocess.run([root / "usr/local/bin/awg-doctor"], check=True)
                    input("\n  Enter · Назад ")
            elif choice == 2:
                services(root)
            elif choice == 3:
                connections(root)
            elif choice == 4:
                ip_change(root)
            elif choice in (5, 6):
                system_report(root, choice == 6)
            elif choice == 7:
                ip_change(root, "doctor_network")
            elif choice == 8:
                compare(root)
            elif choice == 9:
                review(root)
            elif choice == 10:
                review(root, "doctor_load")
            elif choice == 11:
                review(root, "doctor_reserve")
        except doctor.Refused as exc:
            print(str(exc))
            input("\n  Enter · Назад ")
