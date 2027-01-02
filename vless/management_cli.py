"""Command-line contract for az-vless, independent of service activation."""
import argparse
from pathlib import Path

import android_profile
import options
import profiles as p


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Локальный модуль AntiZapret VLESS")
    ap.add_argument("--device-key", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("speed-prepare").add_argument("refs", nargs="+")
    for cmd in ("install", "update", "settings"):
        a = sub.add_parser(cmd)
        if cmd != "settings":
            a.add_argument("--xray", required=cmd == "update")
            a.add_argument("--sha256", required=cmd == "update", help="SHA-256 распакованного бинарника")
        if cmd != "update":
            options.arguments(a, install=cmd == "install")
        if cmd == "install":
            a.add_argument("--restore", type=Path)
            a.add_argument("--accept-clients", action="store_true", help="Подтвердить возврат доступа из архива")
            a.add_argument("--download", action="store_true", help="Скачать проверенный Xray для Linux amd64")
            # Keep the request fingerprint of interrupted standard installs unchanged.
            a.add_argument("--disconnect", action="store_true", default=argparse.SUPPRESS,
                           help="Собрать проверенную предварительную версию Xray для адресного отзыва")
    a = sub.add_parser("device-binding")
    a.add_argument("name")
    a.add_argument("value", choices=("bind","reset","off"))
    a = sub.add_parser("points", help="Точки входа в подписках одного профиля VLESS")
    a.add_argument("name")
    change = a.add_mutually_exclusive_group()
    change.add_argument("--via", action="append", metavar="ИМЯ=АДРЕС",
                        help="Заменить список дополнительных входов. Повторите для каждой точки")
    change.add_argument("--clear", action="store_true", help="Оставить только основной вход")
    a.add_argument("--auto", action="store_true", help="Добавить в INCY профиль «Авто» с проверками связи")
    a.add_argument("--confirm", metavar="ПЛАН", help="Подтвердить показанные изменения")
    for cmd in ("add", "delete", "export", "subscriptions", "rotate", "renew", "quota", "reset-quota", "transport", "page-policy"):
        a = sub.add_parser(cmd)
        a.add_argument("name")
        if cmd == "add":
            a.description = ("Новый профиль разрешает подписки Happ и INCY. Скачивание JSON клиентом выключено. "
                             "Изменить приложения и доступ к файлам можно командой az-vless page-policy.")
            a.add_argument("--days", type=int, default=0)
            a.add_argument("--initial-page-policy", help=argparse.SUPPRESS)
            a.add_argument("--initial-mode", choices=("az", "vpn", "both"), help="Режим нового профиля, по умолчанию только AntiZapret")
            a.add_argument("--quota", help="Общий лимит обоих режимов в ГБ, например 10 или 500MB")
        if cmd in ("renew", "quota"):
            a.add_argument("value", help="Дни" if cmd == "renew" else "Объём в ГБ. 0 снимает лимит")
        if cmd == "transport":
            a.add_argument("value", help="Формат:uTLS:on|off или формат:default. Форматы happ, v2rayng, singbox, vpn")
        if cmd == "page-policy":
            a.add_argument("value", nargs="?", help="Например happ,v2rayng:off или :off:amnezia=on. "
                           "Первый on/off управляет скачиванием JSON, amnezia=on/off отдельно управляет ключом AmneziaVPN.")
        if cmd in ("subscriptions", "export"):
            transport = a.add_mutually_exclusive_group()
            transport.add_argument("--xhttp", action="store_true", default=None, help="Профили XHTTP Reality")
            transport.add_argument("--tcp", dest="xhttp", action="store_false", default=None, help="Профили TCP Reality")
            transport.add_argument("--xhttp-tls", action="store_true", help="XHTTP с собственным сертификатом")
        if cmd == "subscriptions":
            scope = a.add_mutually_exclusive_group()
            scope.add_argument("--app", choices=("happ", "v2rayng", "singbox", "incy"), help="Одна подписка со всеми совместимыми транспортами")
            a.add_argument("--access", choices=("az", "both", "vpn"), help="Для --app по умолчанию только AntiZapret")
            scope.add_argument("--page", choices=("az", "both", "vpn"),
                               help="Страница подключения для всех включённых входов")
            scope.add_argument("--happ", choices=("az", "both"), default="az",
                               help="Happ выдаёт только AntiZapret. Для отдельной ссылки с полным VPN выберите both.")
            scope.add_argument("--vpn-only", action="store_true", help="Только полный VPN, подписка Base64 с одной ссылкой VLESS")
            scope.add_argument("--v2rayng", choices=("az", "both", "vpn"), default="az",
                               help="Подписка v2rayNG для XHTTP. az — AntiZapret, both — оба профиля, vpn — только полный VPN")
        if cmd == "export":
            formats = a.add_mutually_exclusive_group()
            formats.add_argument("--android", choices=android_profile.TARGETS,
                           help="Только экспериментальный JSON AntiZapret с локальным FakeDNS")
            formats.add_argument("--file-app", choices=(*p.PAGE_APPS, "v2rayng-tun", "amnezia"),
                                 help="Файл для администратора. Для amnezia разрешите AmneziaVPN без HWID")
            a.add_argument("--mode", choices=p.MODES, help="Режим для --file-app")
    for cmd in ("backup", "restore"):
        a = sub.add_parser(cmd)
        a.add_argument("file", type=Path)
        if cmd == "restore":
            a.add_argument("--plan", action="store_true")
            a.add_argument("--active-only", action="store_true")
            a.add_argument("--accept-clients", action="store_true", help="Подтвердить возврат доступа из архива")
    a = sub.add_parser("prepare")
    a.add_argument("action", choices=("delete", "rotate", "renew", "quota", "reset-quota", "transport", "page-policy"))
    a.add_argument("name")
    a.add_argument("admin", type=int)
    a.add_argument("value", nargs="?")
    a = sub.add_parser("confirm")
    a.add_argument("nonce")
    a.add_argument("admin", type=int)
    addresses = sub.add_parser("online")
    addresses.add_argument("name")
    addresses.add_argument("--last", action="store_true")
    sub.add_parser("observe")
    sub.add_parser("geo-update")
    a = sub.add_parser("doctor")
    a.add_argument("--domain", default="")
    a.add_argument("--require-warp-route", choices=p.MODES,
                   help="Проверить выбор таблицы и NAT для заданной политики. Фактический внешний IP проверяется отдельно")
    a.add_argument("--probe-port", type=int, default=443)
    sub.add_parser("stats").add_argument("--record", action="store_true",
                                         help="Сохранить показания в общей статистике без сброса счётчиков")
    sub.add_parser("list").add_argument("--all", action="store_true", help="Включить отключённых, показать сроки и лимиты")
    for cmd in ("sync", "remove", "net-up", "net-down", "net-check"):
        sub.add_parser(cmd)
    return ap
