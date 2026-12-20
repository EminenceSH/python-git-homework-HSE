# Python: учебные проекты и анализ данных

Репозиторий с примерами программ на Python: работа с Git/GitHub, HTTP API, перехватом трафика, анализом данных и визуализацией.

## Структура проекта

| Файл или каталог | Описание |
| --- | --- |
| [`hello.py`](hello.py) | Приветствие и вычисление квадрата числа. |
| [`example.ipynb`](example.ipynb) | Блокнот Jupyter Notebook с примером выполнения Python-кода. |
| [`api_homework/`](api_homework/README.md) | Программы для GET-запросов, обработки JSON и получения погоды через API. |
| [`scapy_xss_lab/`](scapy_xss_lab/README.md) | Захват HTTP-трафика Scapy, анализ PCAP и исследование XSS в учебном Google Gruyere. |
| [`hw9_events/`](hw9_events/README.md) | Анализ событий информационной безопасности из JSON с Pandas, Matplotlib и Seaborn. |
| [`hw10_cve_poc/`](hw10_cve_poc/README.md) | Описание CVE-2021-41773 и безопасная офлайн-демонстрация Path Traversal. |
| [`hw11_security_logs/`](hw11_security_logs/README.md) | Анализ WinEventLog и DNS (BOTS v1): нормализация, индикаторы проверки и топ-10. |
| [`hw12_dhcp/`](hw12_dhcp/README.md) | Форензика сетевого дампа PCAPNG: DHCP, IP-адреса, анализ потоков и временная диаграмма. |
| [`hw13_virustotal/`](hw13_virustotal/README.md) | Запросы к VirusTotal API v3: авторизация, JSON, mock-сервер и реальный API. |
| [`python-threat-monitor/`](python-threat-monitor/README.md) | Итоговая работа: автоматизированный мониторинг угроз на основе Suricata и VirusTotal API v3, корреляция событий, оценка риска, реагирование, отчёты и графики. |

## Требования

- Python 3
- Git — для клонирования репозитория
- Библиотека `requests` — для примеров с HTTP API

## Установка и запуск

Клонирование репозитория:

```bash
git clone https://github.com/EminenceSH/python-git-homework-HSE.git
cd python-git-homework-HSE
```

Запуск основной программы:

```bash
python hello.py
```

Вывод:

```text
Привет, мир!
Квадрат числа 5: 25
```

Для работы с HTTP API установите зависимости и запустите нужный скрипт:

```bash
python -m pip install -r api_homework/requirements.txt
python api_homework/posts.py
```

Получение погоды требует API-ключа OpenWeather. Настройка и запуск описаны в [документации к HTTP-примерам](api_homework/README.md).

## Jupyter Notebook

Блокнот [`example.ipynb`](example.ipynb) можно открыть локально в Jupyter Notebook или в [Google Colab](https://colab.research.google.com/github/EminenceSH/python-git-homework-HSE/blob/main/example.ipynb).

## История изменений

Разработка примера `hello.py` с добавлением функции возведения в квадрат выполнена в отдельной ветке и объединена с `main` через [Pull Request #1](https://github.com/EminenceSH/python-git-homework-HSE/pull/1).

Примеры работы с HTTP API добавлены через [Pull Request #2](https://github.com/EminenceSH/python-git-homework-HSE/pull/2).

## Анализ HTTP-трафика и XSS

В каталоге [`scapy_xss_lab/`](scapy_xss_lab/README.md) находятся инструменты для захвата HTTP-трафика в PCAP, анализа GET/POST и HTTP-ответов, а также сравнения обычных запросов с XSS-тестами на изолированном Google Gruyere. Для эксперимента необходим локальный HTTP-сервер и реальные файлы захвата. Подробные инструкции приведены в документации каталога.

## Анализ событий информационной безопасности

Каталог [`hw9_events/`](hw9_events/README.md) содержит учебный JSON-набор событий, генератор воспроизводимых данных, скрипт группировки по полю `signature` и диаграмму распределения типов событий.

## Моделирование CVE-уязвимости

В каталоге [`hw10_cve_poc/`](hw10_cve_poc/README.md) находится описание CVE-2021-41773 и небольшой Python PoC, который формирует демонстрационный HTTP-запрос с закодированным обходом пути **без отправки его в сеть**. Включены пример вывода и автоматические тесты.

## Анализ журналов безопасности

В каталоге [`hw11_security_logs/`](hw11_security_logs/README.md) приведены анализ учебного фрагмента BOTS v1, нормализованные таблицы WinEventLog и DNS, выявленные индикаторы для дополнительной проверки, диаграммы и автоматические тесты. Подробные результаты и ограничения приведены в [аналитической записке](hw11_security_logs/results/analysis.md).

## Форензика сетевого трафика

Каталог [`hw12_dhcp/`](hw12_dhcp/README.md) содержит исходный учебный DHCP-дамп PCAPNG, анализатор с PyShark/TShark и автономной проверкой, CSV/JSON-результаты, график и аналитический отчёт. В файле четыре сообщения DHCP и отсутствуют DNS-запросы; особенности идентификаторов транзакций описаны отдельно.

## Взаимодействие с API антивирусной системы

Каталог [`hw13_virustotal/`](hw13_virustotal/README.md) содержит клиент VirusTotal API v3 для получения отчёта о файле по хэшу. Доступны полноценная локальная имитация HTTP-авторизации с сохранением JSON и режим настоящего запроса через `VT_API_KEY`. Синтетический ответ явно обозначен как учебный, ключи не публикуются.
