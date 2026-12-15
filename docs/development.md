# Документация и разработка

Стабильная версия находится в `main`. Новые функции проходят проверку в [ветке alpha](https://github.com/blindtechnique/az-hub/tree/alpha).

- [Справочник AmneziaWG](awg.md) и [руководство VLESS](vless-reference.md).
- [Что проверяет Доктор](../CONSISTENCY.md) и [совместимость версий AmneziaWG](../tests/interop/README.md).
- [История изменений](../CHANGELOG.md) и [порядок выпуска](../RELEASE.md).

Для локальной проверки на отдельном Linux-стенде запустите `bash tests/run.sh`. При каждом пуше в `main` или `alpha` отдельно запускается [сетевой стенд GitHub Actions](https://github.com/blindtechnique/az-hub/actions/workflows/alpha-network.yml). Он проверяет работу AWG во время изменений VLESS, маршруты и восстановление DNS. См. [стенд AWG](../tests/interop/README.md) и [проверки VLESS](vless-reference.md#проверки).

<details>
<summary>Как подготовить эталонные версии для локальной проверки миграции</summary>


Для сравнения с исходными версиями один раз загрузите два эталонных коммита в локальную базу Git. Команды не меняют рабочее дерево.

```bash
git fetch --no-tags --depth=1 https://github.com/blindtechnique/az-awg2.git 5b6e3fbd16f2857ff26f14118294368ec57f9de7 e032ef6b0ab5688e63691d4e7938d4906e7b5983
```

GitHub Actions загружает эти версии автоматически.

</details>

Проверка закреплённой версии Xray описана в [порядке выпуска](../RELEASE.md#сопровождение-сборки-xray).

[Все руководства](README.md) · [Быстрый старт](../README.md#быстрый-старт)

## Предпросмотр GitHub Pages

Откройте `docs/index.html` из рабочей копии. Для проверки установки сравните пять блоков команд с быстрым стартом стабильного README. Проверьте копирование каждого блока и переключение трёх примеров на мобильной и настольной ширине. Снимки в `docs/assets` должны содержать только вымышленные данные. Перед публикацией убедитесь, что все руководства доступны в `main`.

## Проверка окружения бота

Для общего прогона на Ubuntu нужны Python, `python3-cryptography python3-segno python3-qrcode python3-pil qrencode zbar-tools`, доступ к псевдотерминалу и Node.js 18+. Запустите `python3 tests/preflight.py`, затем `bash tests/run.sh`. В локальном прогоне без Node две проверки пропускаются с сообщением. В CI отсутствие Node останавливает прогон.

Пакеты бота закреплены в `bot/requirements.txt` вместе с транзитивными зависимостями и SHA-256. Для смены версии обновите весь набор, проверьте происхождение пакетов, целевые версии Python и архитектуры. Разрешены только готовые колёса. Хеши защищают от подмены относительно проверенного файла зависимостей. Доверие к самому исходному коду проверяется отдельно.

На машине с теми же ОС, архитектурой и версией Python подготовьте комплект в новом каталоге из корня проекта.

```bash
export AZ_BOT_WHEELS="$(mktemp -d)"
python3 -m pip download --only-binary=:all: --require-hashes -r bot/requirements.txt -d "$AZ_BOT_WHEELS"
python3 tests/runtime122.py
```

Для установки из комплекта укажите в `AZ_BOT_WHEELS` абсолютный путь к локальному каталогу. Это отключает обращение к индексу при установке библиотек бота. Системные пакеты, Python с venv и исходники подготовьте заранее.

Окружения хранятся отдельно в `/opt/antizapret-awg/bot-envs/` по версии Python и хешу файла зависимостей. Перед переключением проверяются зависимости и загрузка обработчиков с фиктивными реквизитами. При ошибке подготовки рабочее окружение не меняется. Старые каталоги сохраняются для отката. Не удаляйте окружения, на которые ссылаются рабочая служба и резервные копии.

Для статической проверки в отдельном окружении выполните `python3 -m pip install --require-hashes --only-binary=:all: -r tests/ruff.txt` (Linux x86_64), затем `ruff check --select F401,F821 bot overlay vless tests patches`.

## Проверки Python

[CI](../.github/workflows/ci.yml) проверяет Ruff импорты, неопределённые имена, повторные ключи и отдельные ошибки синтаксиса и управления потоком. Версия Ruff закреплена в [tests/ruff.txt](../tests/ruff.txt).

Для mypy и покрытия в Ubuntu используются пакеты `mypy` и `python3-coverage`. Из корня репозитория можно повторить проверку пяти модулей и отдельно измерить покрытие трёх модулей администрирования.

```bash
/usr/bin/python3 -m mypy --follow-imports=skip --check-untyped-defs --ignore-missing-imports bot/message_format.py overlay/bin/restore_guide.py vless/access_policy.py bot/dialog_storage.py overlay/bin/az_audit.py
/usr/bin/python3 -m coverage run --branch tests/test_bot_admin_service.py
/usr/bin/python3 -m coverage report --include='*/az_bot_admin.py,*/az_audit.py,*/bot_admins.py' --fail-under=60
```

Порог 60% действует на совокупный результат этих трёх файлов с учётом ветвлений. Тест `tests/test_dialog_storage.py` требует настоящего aiogram из окружения бота. Для него не нужны токен и подключение к Telegram.

### Проверка доступа без Telegram

В окружении бота запустите `python3 tests/reader_dispatch.py`. Тест использует настоящий диспетчер aiogram, локальные сообщения, временный список администраторов и тестовый реестр. Для проверки границ Unix-сокета на изолированном Linux-стенде запустите `python3 tests/test_registry_reader.py`. Сценарий с переходом на другой UID требует root.

[Как отправить изменение](../CONTRIBUTING.md) · [Инженерная история](release-notes.md) · [Архив исходного AZ-AWG2](history-az-awg2.md)
