# Документация и разработка

Стабильная версия находится в `main`. Новые функции проходят проверку в [ветке alpha](https://github.com/blindtechnique/az-hub/tree/alpha).

- [Справочник AmneziaWG](awg.md) и [руководство VLESS](../vless/README.md).
- [Что проверяет Доктор](../CONSISTENCY.md) и [совместимость версий AmneziaWG](../tests/interop/README.md).
- [История изменений](../CHANGELOG.md) и [порядок выпуска](../RELEASE.md).

Для локальной проверки на отдельном Linux-стенде запустите `bash tests/run.sh`. При каждом пуше в `main` или `alpha` отдельно запускается [сетевой стенд GitHub Actions](https://github.com/blindtechnique/az-hub/actions/workflows/alpha-network.yml). Он проверяет работу AWG во время изменений VLESS, маршруты и восстановление DNS. См. [стенд AWG](../tests/interop/README.md) и [проверки VLESS](../vless/README.md#проверки).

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
