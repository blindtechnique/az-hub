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


def fix(root, fields):
    started = time.monotonic()
    plan = repair.preview(root, fields)
    if not ui.approve("Исправить · предпросмотр", plan["text"].splitlines()):
        return "Отменено. Изменений нет."

    def authorize():
        if time.monotonic() - started >= 120:
            raise doctor.Refused("План устарел. Повторите диагностику.")

    with az_audit.console(root, "doctor_fix", fields["key"]):
        return repair.apply(root, fields, plan["digest"], authorize)["text"]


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
        if not result["fix"]:
            input("\n  Enter · Назад ")
            return
        if input("\n  1 · Исправить (предпросмотр)    Enter · Назад › ").strip() != "1":
            return
        print(fix(root, dict(fields, fix=result["fix"])))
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


def ip_change(root):
    page = 0
    while True:
        result = doctor.read(root, dict(op="ip_change", page=page))
        buttons = {}
        if result["more"]:
            buttons[1] = "Следующие"
        if page:
            buttons[2] = "Предыдущие"
        with ui.menu_screen(scroll=True):
            print("\n" + "\n".join(ui.clean(line) for line in result["text"].splitlines()))
            moves = [f"{i} · {title}" for i, title in buttons.items()]
            pick = input("\n  " + "    ".join([*moves, "Enter · Назад › "])).strip()
        if pick not in {str(n) for n in buttons}:
            return
        page += 1 if pick == "1" else -1


def menu(root):
    cases = [key for key in doctor.CASES if key not in ("address", "repair")]
    while True:
        choice = ui.choose("Доктор", [doctor.CASES["address"], "Почему не работает?", "Исправить", "Общая диагностика",
                                     "Смена IP сервера"],
                           "Если есть безопасное действие, в отчёте появится «Исправить» с предпросмотром.")
        if not choice:
            return
        try:
            if choice == 5:
                ip_change(root)
            elif choice == 4:
                with ui.menu_screen(scroll=True):
                    subprocess.run([root / "usr/local/bin/awg-doctor"], check=True)
                    input("\n  Enter · Назад ")
            elif choice in (1, 3):
                guided(root, "address" if choice == 1 else "repair")
            else:
                index = ui.choose("Почему не работает?", [doctor.CASES[k] for k in cases])
                if index:
                    guided(root, cases[index - 1])
        except doctor.Refused as exc:
            print(str(exc))
            input("\n  Enter · Назад ")
