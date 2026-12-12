# Управление

[AWG](#amneziawg) · [Штатные протоколы](#штатные-wireguard-amneziawg-и-openvpn) · [VLESS](#клиенты-vless-и-подписки) · [Удаление](#удаление-клиента) · [Сервер](#обслуживание-сервера)

Клиентов можно создавать в [Telegram](clients.md#telegram-бот) или через SSH. Команды ниже выполняйте от `root`. Выбирайте нужную строку и заменяйте пример имени на своё. Для просмотра существующего клиента повторно создавать его не нужно.

## AmneziaWG

AWG 2.0 использует модуль ядра, 3.1 работает через `amneziawg-go`. У версий независимые интерфейсы, ключи, порты и настройки. Для 3.1 нужен совместимый клиент. На установках с сохранённой 3.0 сверяйте имена сервисов в меню.

Для новой установки используйте следующие имена сервисов.

```bash
# AWG 2.0
awg-client list antizapret                 # Список клиентов AntiZapret
awg-client add phone antizapret            # Выборочная маршрутизация
awg-client add laptop vpn                  # Полный VPN

# AWG 3.1
awg-client list antizapret3
awg-client add mobile antizapret3
awg-client add guest vpn3 --ttl 6h         # Полный VPN на 6 часов
```

Если вы сохранили 3.0 и добавили 3.1 рядом, для 3.1 используйте `antizapret31` и `vpn31`. Сервисы `antizapret3` и `vpn3` в этом случае принадлежат 3.0.

В боте откройте «Клиенты», выберите клиента и нажмите «Скачать конфиг». В AmneziaWG импортируйте `.conf` или отсканируйте QR. Для AmneziaVPN доступен ключ `vpn://`. Штатными клиентами также можно управлять через `/root/antizapret/client.sh`.

```bash
awg-obfuscation                  # Интерактивное меню
awg-obfuscation --show           # Профиль 2.0
awg-obfuscation --v3 --show      # Основная версия 3.x
awg-obfuscation --v31 --show     # Отдельная 3.1 рядом с 3.0
```

Команда `awg-obfuscation --regenerate` меняет сигнатуры AWG 2.0. После смены общего профиля придётся заново выдать конфиги клиентам этого интерфейса. Для обычного обновления эта команда не нужна.

[Справочник AWG](awg.md) охватывает [смену домена](awg.md#как-сменить-домен), [порты](awg.md#порты), [обфускацию](awg.md#настройки-обфускации), [варианты подключения](awg.md#варианты-подключения-awg) и восстановление.

## Штатные WireGuard, AmneziaWG и OpenVPN

```bash
/root/antizapret/client.sh 6                 # Список WireGuard
/root/antizapret/client.sh 4 phone           # WireGuard и штатный AmneziaWG
/root/antizapret/client.sh 3                 # Список OpenVPN
/root/antizapret/client.sh 1 laptop 365      # OpenVPN на 365 дней
```

## Клиенты VLESS и подписки

```bash
az-vless list                               # Действующие клиенты
az-vless add phone --days 7                  # На 7 дней, без --days бессрочно
az-vless subscriptions phone --app happ                      # AntiZapret, все доступные транспорты
az-vless subscriptions phone --app v2rayng --access both     # AntiZapret и полный VPN
az-vless subscriptions phone --app happ --access vpn          # Только полный VPN
az-vless subscriptions phone --app singbox                    # AntiZapret через TCP REALITY
az-vless page-policy phone                                   # Разрешённые приложения и скачивание JSON
az-vless page-policy phone happ,singbox:off                   # Happ и sing-box, без скачивания файлов JSON
az-vless page-policy phone happ,v2rayng,singbox:on            # Вернуть все приложения и скачивание JSON
az-vless export phone --tcp --file-app v2rayng --mode az     # Отдельный JSON для администратора
az-vless subscriptions phone --vpn-only                       # Одна ссылка vless:// в Base64 для TCP REALITY

az-vless list --all                         # Все клиенты, включая отключённых
az-vless renew phone 30                    # Добавить 30 дней, 0 снимает ограничение срока
az-vless quota phone 20                    # Общий лимит 20 ГБ, 0 снимает лимит
az-vless reset-quota phone                 # Начать отсчёт заново, сохранив статистику
az-vless export phone                       # JSON с данными доступа
az-vless settings                           # Текущие настройки
```

Для обновляемых подписок нужна публикация по HTTPS. Разовую ссылку `vless://` можно выдать и без домена подписки. В выводе `subscriptions` передайте владельцу только нужную ссылку. [Установка VLESS и импорт в Happ](vless.md#vless).

## Удаление клиента

Сначала сверьте имя и сервис. У AWG удаление действует на выбранный сервис. У VLESS удаляются оба режима и отзываются подписки клиента.

| Что удалить | Пример команды |
|---|---|
| AWG 2.0 · AntiZapret | `awg-client del phone antizapret` |
| AWG 3.1 · полный VPN | `awg-client del guest vpn3` |
| Штатный WireGuard и его варианты | `/root/antizapret/client.sh 5 phone` |
| OpenVPN | `/root/antizapret/client.sh 2 laptop` |
| VLESS | `az-vless delete phone` |

## Обслуживание сервера

После установки войдите по SSH от root и запустите консоль из любого каталога.

```bash
az-hub
```

В [консоли](console.md) можно создавать клиентов, менять срок и квоту, запускать диагностику, создавать резервные копии и смотреть отчёты. Если имя команды уже занято, откройте меню из каталога проекта через `bash install.sh --menu`. Для скриптов и внешних панелей сохраняются прежние команды.

| Задача | Команда |
|---|---|
| Проверить [расписания копий и отчётов](hub-backup.md#расписания) | `bash install.sh --schedule status` |
| [Общая статистика](operations.md#статистика) | `python3 /opt/antizapret-awg/awg_stats.py overview` |
| [Доктор](operations.md#диагностика) | `awg-doctor` |
| Сохранить AntiZapret, AZ Hub и инструкцию | `bash install.sh --backup` |
| Проверить комплект на новом VPS без установки | `bash install.sh --recover --plan` |
| Сохранить [только AZ Hub](hub-backup.md) | `python3 -IB /opt/antizapret-awg/components.pyz hub-backup backup --encrypt` |
| Сохранить зашифрованную копию AWG | `awg-backup backup --encrypt` |
| Проверить план восстановления AWG | `awg-backup restore "$ARCHIVE" --plan` |
| Сохранить состояние VLESS | `az-vless backup "/root/vless-$(date +%Y%m%d-%H%M%S).json"` |
| Обновить бота, статистику и Доктор из каталога проекта | `bash install.sh --vless-tools` |

**Бэкап → Оба архива и инструкция** отправляет администратору в личный чат штатную копию AntiZapret и отдельную копию AZ-Hub с AWG, VLESS, карточками, статистикой и оформлением. Архивы содержат приватные ключи без пароля. Сохраните их вне VPS вместе с инструкцией. Настройки бота сохраните отдельно.

В **Бэкап → Расписание копий** каждый администратор может включить доставку себе в Telegram. Владелец также управляет расписанием хранения на VPS и получает сводки через **Информация → Отчёты по расписанию**. По умолчанию все расписания выключены.

**Если VPS потерян**, загрузите оба архива и `restore.txt` на чистый сервер в `/root`. Из каталога проекта запустите по SSH `bash install.sh --recover`. Бот на новом сервере понадобится только после переноса. [Порядок восстановления и смена адреса](hub-backup.md#если-исходный-vps-потерян).

В меню **Восстановить** можно проверить и применить копию этого сервера. Штатное восстановление AntiZapret перезагружает VPS. При полном откате после загрузки нажмите **Продолжить AZ-Hub**. Для [переезда на новый VPS](hub-backup.md) нужен SSH. Мастер предложит сохранить прежние ссылки. При ручном переносе для этого есть `--keep-links`.

**Для отдельного архива AWG** перед восстановлением укажите путь к архиву в переменной `ARCHIVE`. Проверьте план. Команда `awg-backup restore "$ARCHIVE"` заменит текущие данные AWG содержимым архива. Порядок действий описан отдельно для [AWG](awg.md#резервные-копии-и-восстановление) и [VLESS](../vless/README.md#обновление-резервная-копия-и-удаление).

[Все руководства](README.md) · [Быстрый старт](../README.md#быстрый-старт)
