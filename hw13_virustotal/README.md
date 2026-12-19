# ДЗ №13 — взаимодействие с VirusTotal API v3

Python-скрипт выполняет HTTP GET-запрос к API антивирусной системы, передаёт ключ авторизации в заголовке `x-apikey`, обрабатывает JSON и выводит статистику последнего анализа файла. Реализованы два режима: работа с локальным mock-сервером и обращение к реальному VirusTotal.

Содержание задания основано на учебном блокноте **«17_18_VirusTotal_API_Practice (1).ipynb»**. Для примера используется MD5 `44d88612fea8a8f36de82e1278abb02f` из материалов вебинара. Значения статистики в mock-режиме придуманы исключительно для демонстрации обработки JSON и **не являются результатами VirusTotal**.

## Структура

| Путь | Назначение |
| --- | --- |
| [`vt_api.py`](vt_api.py) | API-клиент, проверка ответа, вывод JSON и статистики. |
| [`mock_server.py`](mock_server.py) | Временный HTTP-сервер на `127.0.0.1`, эмулирующий авторизацию и ответ API v3. |
| [`mock_report.json`](mock_report.json) | Синтетический JSON-ответ с полем `last_analysis_stats`. |
| [`results/response_mock.json`](results/response_mock.json) | Результат фактического запуска в mock-режиме. |
| [`test_vt_api.py`](test_vt_api.py) | Тесты авторизации, ошибок и сохранения JSON. |
| [`requirements.txt`](requirements.txt) | Библиотека `requests`. |

## Подготовка Python

Требуется Python 3.10+ и `requests`. Модуль `json` входит в стандартную библиотеку Python, поэтому отдельно устанавливать его не нужно.

В терминале Fish на CachyOS (из корня клонированного репозитория):

```fish
cd /Projects/HSE/python-git-homework-HSE
python -m venv .venv
source .venv/bin/activate.fish
python -m pip install -r hw13_virustotal/requirements.txt
```

Если `.venv` уже существует, создание окружения можно пропустить. Если репозиторий ещё не клонирован, сначала нужно выполнить `git clone` в `/Projects/HSE`.

## Режим 1. Локальная имитация API (ключ не требуется)

```fish
python hw13_virustotal/vt_api.py --mode mock
```

Скрипт на время запроса запускает локальный HTTP-сервер только на `127.0.0.1`, выполняет **настоящий GET-запрос** через `requests` с демонстрационным значением `x-apikey`, получает HTTP 200 и JSON. Без заголовка или с неправильным ключом локальный сервер возвращает HTTP 401. После получения ответа сервер останавливается.

Скрипт выводит полученный JSON и четыре значения из `data.attributes.last_analysis_stats`, затем записывает JSON в `results/response_mock.json`. Показатели в этом файле синтетические.

**Это полноценная локальная демонстрация механизма авторизации и обработки API-ответа**, но не проверка доступности настоящего VirusTotal.

## Режим 2. Реальный VirusTotal API

Зарегистрируйтесь или войдите в [VirusTotal](https://www.virustotal.com/) и получите собственный ключ в [настройках API](https://www.virustotal.com/gui/my-apikey). Сервис использует API v3, запрос `GET https://www.virustotal.com/api/v3/files/{id}` и заголовок `x-apikey`.

В Fish можно вводить ключ без отображения символов:

```fish
read --silent --prompt-str 'VirusTotal API key: ' VT_API_KEY
set --export VT_API_KEY $VT_API_KEY
python hw13_virustotal/vt_api.py --mode live
set --erase VT_API_KEY
```

Не публикуйте ключ в GitHub или переписке. Скрипт берёт его из переменной окружения `VT_API_KEY` и не сохраняет в JSON. В `live`-режиме JSON-ответ по умолчанию записывается в `results/response_live.json`, который исключён из Git; перед публикацией любого реального ответа следует проверить его содержимое. Отправляется **только хэш**; никакие файлы на VirusTotal не загружаются. Не следует запрашивать хэши конфиденциальных или личных файлов.

При HTTP 401 скрипт сообщает об ошибке авторизации, при HTTP 429 — о превышении квоты. Если в ответе нет статистики, это будет явно указано, без придумывания значений.

## Параметры

```fish
# Изменить хэш (MD5, SHA-1 или SHA-256):
python hw13_virustotal/vt_api.py --mode mock --hash 44d88612fea8a8f36de82e1278abb02f

# Явно указать путь для JSON:
python hw13_virustotal/vt_api.py --mode mock --output hw13_virustotal/results/response_mock.json
```

В `live`-режиме используется HTTPS и персональный API-ключ; в `mock`-режиме сетевое взаимодействие ограничено локальным компьютером.

## Тестирование

Из корневого каталога репозитория:

```fish
python -m unittest discover -s hw13_virustotal -p 'test_*.py' -v
```

Тесты проверяют успешную авторизацию через заголовок, отказы при отсутствующем и неверном ключе, обработку недопустимого хэша, вывод статистики, создание JSON-файла и необходимость `VT_API_KEY` для реального API. Тесты не используют внешний сервис.

## Источники

- Учебный материал: «17_18_VirusTotal_API_Practice (1).ipynb» (вебинар 17–18).
- [VirusTotal API: Get a file report](https://docs.virustotal.com/reference/file-info).
- [VirusTotal API: Authentication](https://docs.virustotal.com/reference/authentication).
