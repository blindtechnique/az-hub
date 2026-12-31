<div align="center">

<a href="https://blindtechnique.github.io/az-hub/"><img src="docs/assets/az-hub.svg" width="72" height="72" alt="Сайт AZ Hub"></a>

# AZ Hub · управление VPN для AntiZapret

**Одна карточка на человека, общий лимит на все его устройства.**
Управляйте доступом через Telegram или SSH. Подсети, DNS и списки маршрутизации остаются у AntiZapret.

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![AmneziaWG](https://img.shields.io/badge/AmneziaWG-2.0%20%C2%B7%203.1-2ea44f)](docs/commands.md#amneziawg)
[![VLESS](https://img.shields.io/badge/VLESS-REALITY%20%C2%B7%20XHTTP%20TLS-7654C4.svg)](docs/vless.md#vless)
[![OS](https://img.shields.io/badge/Ubuntu%2024.04%2B%20%C2%B7%20Debian%2013%2B-e95420?logo=ubuntu&logoColor=white)](docs/installation.md#установка)
[![Bash](https://img.shields.io/badge/bash-4EAA25?logo=gnubash&logoColor=white)](install.sh)
[![Telegram bot](https://img.shields.io/badge/Telegram-бот-26A5E4?logo=telegram&logoColor=white)](docs/clients.md#telegram-бот)
[![Based on AntiZapret-VPN](https://img.shields.io/badge/based%20on-AntiZapret--VPN-555)](https://github.com/GubernievS/AntiZapret-VPN)

OpenVPN · WireGuard · AmneziaWG 1.5, 2.0 и 3.1 · VLESS

**Попробовать без установки** · [Бот](https://blindtechnique.github.io/az-hub/demo.html) · [Консоль](https://blindtechnique.github.io/az-hub/console.html) · [Страница подключения](https://blindtechnique.github.io/az-hub/connect.html)

[Стабильная версия 1.8.0](https://github.com/blindtechnique/az-hub/releases/tag/v1.8.0) · [История изменений](CHANGELOG.md)

</div>

## Быстрый старт

Команды ниже устанавливают стабильную ветку `main`. Для нового сервера рекомендуем Ubuntu 24.04 на amd64. Перед установкой проверьте [системные требования](docs/installation.md#системные-требования) и [ограничения VLESS](docs/vless.md#ограничения-vless).

Подключитесь к серверу по SSH от `root`. Скопируйте блок для своего случая. Если проект уже есть в `/root/az-hub`, проверьте ветку командой `git -C /root/az-hub branch --show-current`. В пунктах 1–3 пропускайте установку Git и клонирование только при совпадении ветки. Если ветка другая, используйте отдельный каталог для клонирования и перехода в него.

### 1. AntiZapret уже установлен

Клиентами и списками можно управлять сразу после установки AZ Hub. Для обновления кода прежней базы через AZ Hub владелец сервера сначала [проверяет и принимает её под управление](docs/update.md#безопасное-обновление-antizapret) командой `az-hub --base-update adopt`.

Запустите мастер AZ Hub и выберите нужные компоненты. Если на сервере работают другие панели, сначала [проверьте совместимость](docs/installation.md#если-на-vps-уже-есть-другие-службы).

```bash
apt-get update && apt-get install -y git &&
git clone --branch main --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub &&
cd /root/az-hub && bash install.sh
```

### 2. Чистый VPS

Используйте отдельный VPS. Штатный установщик AntiZapret меняет пакеты и правила сети, отключает IPv6 и может автоматически перезагрузить VPS. Убедитесь, что доступны SSH по IPv4 и консоль хостера. Команда установит Git и Python, скачает AZ Hub и проверит сервер без изменения сетевых настроек.

```bash
apt-get update && apt-get install -y git python3 &&
git clone --branch main --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub &&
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
git clone --branch main --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub &&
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

Переход поддерживается с обеих веток AZ-AWG2. Канал AZ Hub задаёт параметр `--branch` при клонировании. Если уже установлен VLESS, [обновите его отдельно](docs/update.md#3-обновите-vless-если-он-установлен).

## Управление сервером

Подключитесь по SSH от root и выполните `az-hub`. В разделе **Клиенты** откройте карточку, чтобы продлить доступ, задать квоту или ограничить скорость всех устройств. Локальные отчёты доступны и без Telegram.

[Консоль](docs/console.md) · [Роли и уведомления](docs/clients.md#администраторы-и-права) · [Скорость и нагрузка](docs/clients-reference.md#нагрузка-на-сервер) · [Обновление и удаление](docs/update.md)

### Как совместить MTProxyL и заглушку AZ Hub

MTProxyL нужен только для прокси Telegram. Устанавливайте его отдельно. **Не соглашайтесь остановить системный nginx или заменить его настройки.** Если сайт и VLESS уже работают, оставьте им TCP 80 и 443.

- Для Telemt выделите свободный внешний порт, например TCP 4443. В Docker с сетью `host` действуют те же ограничения.
- Для Selfmask подготовьте отдельный PQ nginx MTProxyL и сертификат домена. Используйте свободный локальный порт, обычно `127.0.0.1:8444`. Не открывайте его наружу. [Как проверить порты и сертификат](docs/coexistence.md#mtproxyl-и-сайт).

Оформление выберите один раз в **Компоненты → Заглушка**. В **Компоненты → MTProxyL → Selfmask** действие **Включить** использует домен сайта и копию его публичных страниц. **Выключить** возвращает прежний домен FakeTLS. Основная заглушка остаётся на месте.

Переключение перезапускает прокси. При смене домена старые ссылки FakeTLS могут перестать работать, а ссылки Secure (`dd`) при включённом Selfmask не работают. [Проверьте совместимость до подтверждения](docs/console.md#заглушка-az-hub-для-selfmask).

## Первое подключение

1. В Telegram откройте **Клиенты → Создать**. В консоли `az-hub` выберите **Клиенты → Создать клиента**.
2. Выберите постоянный или временный доступ, введите имя и выберите установленный протокол. Для выборочного доступа используйте **AntiZapret**. Чтобы направить весь трафик через сервер, выберите **Полный VPN**.
3. В карточке откройте **Выдать доступ**. Выберите **Создать страницу подключения** или **Ссылка и QR-код** для действующей страницы. Проверьте права перед отправкой. Если страница отключена, выберите **Скачать конфиги себе**. Храните ссылки и QR как пароли.

Для VLESS и AmneziaWG рекомендуем [INCY](https://incy.cc/). В карточке откройте **Подключения → Приложения и файлы**. Если доступен роутер, пункт называется **Приложения, файлы и роутер**. Для общей подписки разрешите **Happ и INCY** у VLESS без привязки HWID и **INCY** у AWG. Скачивание `.conf` и JSON можно оставить выключенным. Подписка содержит ключи доступа. Перед подтверждением проверьте, что получат все владельцы ссылки. Для импорта выберите **Единая подписка INCY → Открыть в INCY**. После изменения доступа обновите группу в приложении. [Выдача в INCY и AmneziaVPN](docs/clients.md#incy-и-amneziavpn)

Чтобы остановить полный VPN только для VLESS, откройте **Клиенты → карточка → Подключения**, выключите **VLESS · VPN** и подтвердите изменения. Другие подключения сохранятся. [Как работает матрица](docs/clients-reference.md#режимы-доступа). Исключение профиля со страницы меняет только выдачу по ссылке.

Если планируете [ограничивать скорость](docs/clients-reference.md#нагрузка-на-сервер), оставьте запас оперативной памяти и процессора. Чем больше клиентов с лимитами и одновременных передач, тем выше нагрузка на VPS.

Установщик запускает бота от отдельного пользователя `az-hub-bot`. Операции с правами root выполняют локальные службы. Назначайте администраторами только тех, кому доверяете ключи всех клиентов и резервные копии. [Безопасность и сообщение о проблеме](SECURITY.md).

## Страница подключения, Telegram и консоль

<p>
  <a href="https://blindtechnique.github.io/az-hub/connect.html"><img src="docs/assets/connect.png" width="275" alt="Единая подписка INCY для VLESS и AmneziaWG"></a>
  <a href="https://blindtechnique.github.io/az-hub/demo.html"><img src="docs/assets/bot.png" width="275" alt="Карточка Anna с остатком квоты и нижней клавиатурой владельца"></a>
</p>
<a href="https://blindtechnique.github.io/az-hub/console.html"><img src="docs/assets/console.png" width="565" alt="Консоль az-hub · подключения Анны по действующей ссылке и переход к странице"></a>

Снимки сделаны в локальных демо с вымышленными данными. Нажатие на снимок открывает опубликованную версию. Чтобы увидеть демо именно из этой ветки, откройте `docs/index.html` в браузере из скачанного репозитория.

- **Бот.** В `/my` запросите ещё 5 ГБ для Anna. В `/start` рассмотрите заявку. Попробуйте найти карточку через нижнюю кнопку «Клиенты».
- **Консоль.** В карточке Anna откройте «Выдать доступ → Страница подключения». Сравните права прежней ссылки с планом синхронизации.
- **Страница клиента.** Из бота или консоли открывается пример с правами и квотой на момент перехода. В отдельном демо доступны все примеры, включая INCY, прокси для Telegram и профили для роутеров.

## Обновление

> Перед обновлением сохраните резервную копию вне VPS. После переноса данных в отдельный каталог возврат через меню на 1.5.1 и более ранние версии заблокирован. [Как подготовиться к переходу](docs/update.md#переход-на-170).

В [консоли](docs/console.md#обновить-az-hub) выполните `az-hub` и выберите **Обновление и канал**. В Telegram откройте **🔄 Обновление**, проверьте версию и список компонентов, затем выберите **Обновить с резервной копией**. [Первый переход со старой версии и команды SSH](docs/update.md#обновление).

Владелец и суперадмины получают личные уведомления о стабильных релизах `main`. Настройки находятся в **Уведомления → Сервер**. Там же отдельно включаются уведомления о версиях AntiZapret. Бот ничего не устанавливает автоматически.

## Руководства

| Задача | Куда перейти |
| --- | --- |
| Установить AZ Hub рядом с другими службами | [Установка и порты](docs/installation.md) · [Совместимость](docs/coexistence.md) |
| Установить AWG 2.0, 3.1 или обе версии без служб AZ Hub | [Отдельный AWG и AdminPanelAZ](docs/adminpanel.md#отдельный-awg-для-сторонней-панели) |
| Удалить AZ Hub и сохранить AntiZapret | [План, резервная копия и удаление](docs/update.md#удаление-az-hub) |
| Выбрать протокол | [Сравнение и схемы](docs/how-it-works.md) · [VLESS на своём домене](docs/vless.md#только-свой-домен) |
| Выдать доступ и управлять устройствами | [Telegram и клиенты](docs/clients.md) · [Страница подключения](docs/clients-reference.md) |
| Настроить самообслуживание | [Приглашения, заявки и сброс HWID](docs/client-menu.md) |
| Изменить срок или лимит по SSH | [Меню az-hub](docs/console.md) · [Справочник команд](docs/commands.md) |
| Найти причину сбоя | [Статистика и Доктор](docs/operations.md) |
| Перенести или обновить сервер | [Копии и восстановление](docs/hub-backup.md) · [Обновление и переход с AZ-AWG2](docs/update.md) |
| Перенести одну карточку между совместимыми ВМ | [Экспериментальная процедура для стенда](docs/card-transfer.md) |

[English quick start](docs/quick-start-en.md) · [Участие в проекте](CONTRIBUTING.md) · [Вся документация](docs/README.md) · [Авторы](AUTHORS.md)

Проект использует [AntiZapret VPN](https://github.com/GubernievS/AntiZapret-VPN), [AmneziaWG](https://github.com/amnezia-vpn) и [Xray-core](https://github.com/XTLS/Xray-core). Идеи для установки и обфускации заимствованы у [amneziawg-installer](https://github.com/bivlked/amneziawg-installer) и [AmneziaWG-Architect](https://github.com/Vadim-Khristenko/AmneziaWG-Architect).

[Лицензия GPLv3](LICENSE)
