<div align="center">

<a href="https://blindtechnique.github.io/az-hub/"><img src="docs/assets/az-hub.svg" width="72" height="72" alt="Сайт AZ Hub"></a>

# AZ Hub · управление VPN для AntiZapret

**Задайте человеку срок, квоту и скорость один раз для всех его устройств.**
В Telegram или по SSH выберите, какие подключения он получит по одной ссылке.

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![AmneziaWG](https://img.shields.io/badge/AmneziaWG-2.0%20%C2%B7%203.1-2ea44f)](docs/commands.md#amneziawg)
[![VLESS](https://img.shields.io/badge/VLESS-REALITY%20%C2%B7%20XHTTP%20TLS-7654C4.svg)](docs/vless.md#vless)
[![OS](https://img.shields.io/badge/Ubuntu%2024.04%2B%20%C2%B7%20Debian%2013%2B-e95420?logo=ubuntu&logoColor=white)](docs/installation.md#установка)
[![Bash](https://img.shields.io/badge/bash-4EAA25?logo=gnubash&logoColor=white)](install.sh)
[![Telegram bot](https://img.shields.io/badge/Telegram-бот-26A5E4?logo=telegram&logoColor=white)](docs/clients.md#telegram-бот)
[![Based on AntiZapret-VPN](https://img.shields.io/badge/based%20on-AntiZapret--VPN-555)](https://github.com/GubernievS/AntiZapret-VPN)

OpenVPN · WireGuard · AmneziaWG 1.5, 2.0 и 3.1 · VLESS

**Попробовать без установки** · [Бот](https://blindtechnique.github.io/az-hub/demo.html) · [Консоль](https://blindtechnique.github.io/az-hub/console.html) · [Страница подключения](https://blindtechnique.github.io/az-hub/connect.html)

</div>

> [!IMPORTANT]
> Это ветка разработки **alpha**. Для рабочего сервера доступна [стабильная версия](https://github.com/blindtechnique/az-hub/tree/main). Перед обновлением сохраните копию вне VPS.

## Быстрый старт

Для нового сервера рекомендуем Ubuntu 24.04 на amd64. Перед установкой проверьте [системные требования](docs/installation.md#системные-требования) и [ограничения VLESS](docs/vless.md#ограничения-vless).

Подключитесь к серверу по SSH от `root`. Скопируйте блок для своего случая. Если проект уже есть в `/root/az-hub`, в пунктах 1–3 пропустите установку Git и клонирование.

### 1. AntiZapret уже установлен

Клиентами и списками можно управлять сразу после установки AZ Hub. Для обновления кода прежней базы через AZ Hub владелец сервера сначала [проверяет и принимает её под управление](docs/update.md#безопасное-обновление-antizapret) командой `az-hub --base-update adopt`.

Запустите мастер AZ Hub и выберите нужные компоненты. Если на сервере работают другие панели, сначала [проверьте совместимость](docs/installation.md#если-на-vps-уже-есть-другие-службы).

```bash
apt-get update && apt-get install -y git &&
git clone --branch alpha --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub &&
cd /root/az-hub && bash install.sh
```

<details>
<summary>Установить конкретный выпуск v1.5.0 поверх штатного AntiZapret</summary>

Для первой установки выполните этот блок вместо предыдущего. Нужен новый каталог. При несовпадении коммита мастер не запустится.

```bash
apt-get update && apt-get install -y git &&
git clone --depth 1 --branch v1.5.0 --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub-1.5.0 &&
cd /root/az-hub-1.5.0 &&
test "$(git rev-parse HEAD)" = a493b501f5ed9fb7302860455828fb905925bc06 &&
git switch -c main &&
bash install.sh
```

В установщике v1.5.0 канал определяется по имени ветки. Команда `git switch -c main` создаёт локальную ветку на проверенном коммите тега. Установится именно v1.5.0, а в дальнейшем AZ Hub предложит обновление только до опубликованных стабильных выпусков.

</details>

### 2. Чистый VPS

Используйте отдельный VPS. Штатный установщик AntiZapret меняет пакеты и правила сети, отключает IPv6 и может автоматически перезагрузить VPS. Убедитесь, что доступны SSH по IPv4 и консоль хостера. Команда установит Git и Python, скачает AZ Hub и проверит сервер без изменения сетевых настроек.

```bash
apt-get update && apt-get install -y git python3 &&
git clone --branch alpha --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub &&
cd /root/az-hub && bash install.sh --check-base
```

Если проверка обнаружила конфликт, остановитесь и [проверьте сеть](docs/coexistence.md#ipv6-и-ifupdown). Иначе установите базу по [штатной инструкции AntiZapret](https://github.com/GubernievS/AntiZapret-VPN#readme). Для AWG включите WireGuard. После перезагрузки проверьте SSH и работу базы, затем запустите мастер AZ Hub.

```bash
cd /root/az-hub && bash install.sh
```

[Установка закреплённой версии базы через `--install-base` и проверка подсетей](docs/installation.md#установите-antizapret-на-чистом-vps).

### 3. Восстановление из бэкапа на новом VPS

В меню **Бэкап** или через `bash install.sh --backup` получите оба архива и `restore.txt`. Сохраните комплект вне VPS. **Для новых копий нужен пароль.** Храните его отдельно от архивов. Если копию создал сервер по расписанию, [заранее заберите пароль с VPS](docs/hub-backup.md#какой-пароль-понадобится).

На новом VPS поместите комплект в `/root`, включая все части больших архивов. Подготовьте токен Telegram отдельно.

```bash
apt-get update && apt-get install -y git &&
git clone --branch alpha --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub &&
cd /root/az-hub && bash install.sh --recover
```

После перезагрузки продолжите восстановление

```bash
bash /var/lib/az-hub/recovery/project/install.sh --recover
```

Мастер сверит контрольные суммы. Чтобы сохранить действующие ссылки, подтвердите это после проверки домена и прав доступа. [Как переехать на другой сервер или восстановить старую копию](docs/hub-backup.md#если-исходный-vps-потерян).

### 4. Переход с AZ-AWG2 (main или alpha)

Если уже установлен AWG из **az-awg2**, сохраните резервную копию вне VPS и откройте вторую SSH-сессию. Скачайте AZ Hub в новый каталог и проверьте план.

```bash
git clone --branch main --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub-migration &&
cd /root/az-hub-migration && bash install.sh --update --plan
```

Если интерфейсы и порты совпадают, обновите AWG и бота с проверкой копии и автоматическим откатом при ошибке. Возможен короткий перерыв связи.

```bash
cd /root/az-hub-migration && bash install.sh --safe-update && awg-doctor
```

Обе исходные ветки переходят на стабильную `main`. Для тестового канала замените `--branch main` на `--branch alpha`. Если уже установлен VLESS, [обновите его отдельно](docs/update.md#3-обновите-vless-если-он-установлен).

## Что меняется в 1.5.0

- **Бот** работает от отдельного пользователя. Владелец и суперадмины могут открыть [журнал действий](docs/clients.md#журнал-действий). Для смены ролей и восстановления из бота можно [включить подтверждение через SSH](docs/threat-model.md#дополнительное-подтверждение-из-консоли).
- **Роутеры** получают файлы для Keenetic / Netcraze, MikroTik / RouterOS, OpenWrt и TP-Link. Выбор зависит от прошивки и прав ссылки. [Таблица совместимости](docs/clients.md#профили-для-роутеров).
- **Обслуживание** включает [оповещения Доктора](docs/operations.md#диагностика) и [локальную геолокацию DB-IP](docs/operations.md#геолокация-клиентов). При ошибке загрузки рабочая пара баз сохраняется.

[Что ещё изменилось](CHANGELOG.md)

## Управление сервером

Подключитесь по SSH от root и выполните `az-hub`. В разделе **Клиенты** откройте карточку, чтобы продлить доступ, задать квоту или ограничить скорость всех устройств. Локальные отчёты доступны и без Telegram.

[Консоль](docs/console.md) · [Роли и уведомления](docs/clients.md#администраторы-и-права) · [Скорость и нагрузка](docs/clients-reference.md#нагрузка-на-сервер) · [Обновление и удаление](docs/update.md)

## Первое подключение

1. В Telegram откройте **Клиенты → Создать**. В консоли `az-hub` выберите **Клиенты → Создать клиента**.
2. Выберите постоянный или временный доступ, введите имя и выберите установленный протокол. Для выборочного доступа используйте **AntiZapret**. Чтобы направить весь трафик через сервер, выберите **Полный VPN**.
3. В карточке откройте **Протоколы страницы подключения**, отметьте нужные профили и проверьте выбор. Передайте клиенту ссылку или QR. Если страница отключена, выдайте конфиг через **Протоколы**. Храните ссылки и QR как пароли.

Чтобы ранее выданный полный VPN перестал работать, откройте **Режимы доступа** и отключите его. Исключение профиля со страницы меняет только выдачу по ссылке.

Если планируете [ограничивать скорость](docs/clients-reference.md#нагрузка-на-сервер), оставьте запас оперативной памяти и процессора. Чем больше клиентов с лимитами и одновременных передач, тем выше нагрузка на VPS.

Установщик запускает бота от отдельного пользователя `az-hub-bot`. Операции с правами root выполняют локальные службы. Назначайте администраторами только тех, кому доверяете ключи всех клиентов и резервные копии. [Безопасность и сообщение о проблеме](SECURITY.md).

## Страница подключения, Telegram и консоль

<p>
  <a href="https://blindtechnique.github.io/az-hub/connect.html"><img src="docs/assets/connect.png" width="275" alt="Страница подключения с остатком трафика и выбором приложения"></a>
  <a href="https://blindtechnique.github.io/az-hub/demo.html"><img src="docs/assets/bot.png" width="275" alt="Пример карточки с квотой, трафиком и подключениями в боте"></a>
</p>
<a href="https://blindtechnique.github.io/az-hub/console.html"><img src="docs/assets/console.png" width="565" alt="Консоль az-hub с управлением сроком и общей квотой"></a>

Нажмите на снимок, чтобы открыть демо. Примеры используют вымышленные данные. В боте попробуйте изменить состав страницы, в консоли пополните квоту, а на странице клиента выберите **Роутер**.

## Обновление

В [консоли](docs/console.md#обновить-az-hub) выполните `az-hub` и выберите **Обновление и канал**. В Telegram откройте **🔄 Обновление**, проверьте версию и список компонентов, затем выберите **Обновить с резервной копией**. [Первый переход со старой версии и команды SSH](docs/update.md#обновление).

Владелец и суперадмины получают личные уведомления о стабильных релизах `main`. Настройки находятся в **Уведомления → Сервер**. Там же отдельно включаются уведомления о версиях AntiZapret. Бот ничего не устанавливает автоматически.

## Руководства

| Задача | Куда перейти |
| --- | --- |
| Установить AZ Hub рядом с другими службами | [Установка и порты](docs/installation.md) · [Совместимость](docs/coexistence.md) |
| Удалить AZ Hub и сохранить AntiZapret | [План, резервная копия и удаление](docs/update.md#удаление-az-hub) |
| Выбрать протокол | [Сравнение и схемы](docs/how-it-works.md) · [VLESS на своём домене](docs/vless.md#только-свой-домен) |
| Выдать доступ и управлять устройствами | [Telegram и клиенты](docs/clients.md) · [Страница подключения](docs/clients-reference.md) |
| Изменить срок или лимит по SSH | [Меню az-hub](docs/console.md) · [Справочник команд](docs/commands.md) |
| Найти причину сбоя | [Статистика и Доктор](docs/operations.md) |
| Перенести или обновить сервер | [Копии и восстановление](docs/hub-backup.md) · [Обновление и переход с AZ-AWG2](docs/update.md) |

[English quick start](docs/quick-start-en.md) · [Участие в проекте](CONTRIBUTING.md) · [Вся документация](docs/README.md) · [История версий](CHANGELOG.md) · [Авторы](AUTHORS.md)

Проект использует [AntiZapret VPN](https://github.com/GubernievS/AntiZapret-VPN), [AmneziaWG](https://github.com/amnezia-vpn) и [Xray-core](https://github.com/XTLS/Xray-core). Идеи для установки и обфускации заимствованы у [amneziawg-installer](https://github.com/bivlked/amneziawg-installer) и [AmneziaWG-Architect](https://github.com/Vadim-Khristenko/AmneziaWG-Architect).

[Лицензия GPLv3](LICENSE)
