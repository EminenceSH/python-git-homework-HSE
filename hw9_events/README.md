# Анализ событий информационной безопасности

Проект демонстрирует обработку набора событий ИБ в формате JSON с использованием **Pandas**, **Matplotlib** и **Seaborn**. Основной показатель — распределение событий по типам, указанным в поле `signature`.

## Файлы

| Файл | Назначение |
| --- | --- |
| [`events.json`](events.json) | Пример набора из 80 синтетических событий информационной безопасности. |
| [`generate_events.py`](generate_events.py) | Воспроизводимая генерация набора данных. |
| [`analyze.py`](analyze.py) | Загрузка JSON в DataFrame, агрегация по `signature`, создание диаграммы. |
| [`results/event_distribution.svg`](results/event_distribution.svg) | Диаграмма распределения событий. |
| [`results/signature_counts.csv`](results/signature_counts.csv) | Количество событий по каждому типу. |
| [`requirements.txt`](requirements.txt) | Зависимости Python. |

В данных используются искусственно созданные события и IP-адреса из диапазонов, зарезервированных для документации. Реальные журналы безопасности не включены.

## Установка и запуск

Требуется Python 3.10 или новее. Из корневой папки репозитория:

```bash
python -m pip install -r hw9_events/requirements.txt
python hw9_events/analyze.py
```

Скрипт загружает `hw9_events/events.json` в Pandas DataFrame, группирует записи по `signature`, выводит количество событий каждого типа и сохраняет диаграмму в `hw9_events/results/event_distribution.svg`.

Для использования другого JSON-файла или формата изображения:

```bash
python hw9_events/analyze.py --input hw9_events/events.json --output hw9_events/results/custom_chart.png
```

Для повторной генерации исходных данных:

```bash
python hw9_events/generate_events.py
```

## Структура данных

Каждая запись в JSON включает:

- `event_id` — идентификатор события;
- `timestamp` — время регистрации (UTC);
- `signature` — тип события информационной безопасности;
- `severity` — уровень значимости;
- `src_ip` и `dest_ip` — учебные IP-адреса источника и назначения.

## Пример результата

![Распределение событий по типам](results/event_distribution.svg)

| Тип события (`signature`) | Количество |
| --- | ---: |
| Suspicious Login Attempt | 28 |
| Port Scan Detected | 20 |
| Malware Signature Match | 14 |
| Access Denied | 10 |
| Phishing URL Detected | 8 |
| **Всего** | **80** |

Скрипт можно применить к любому JSON-файлу, содержащему массив объектов с полем `signature`.
