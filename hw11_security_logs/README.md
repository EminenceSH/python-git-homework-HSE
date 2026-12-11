# Анализ журналов WinEventLog и DNS (BOTS v1)

Учебный проект на **Python**, **Pandas**, **Matplotlib** и **Seaborn** для нормализации, первичной фильтрации и визуализации событий информационной безопасности. Используется предоставленная выборка экспорта Splunk BOTS v1: **38 записей**, в том числе **35 WinEventLog** и **3 DNS**.

## Содержимое

| Путь | Назначение |
| --- | --- |
| [`botsv1.json`](botsv1.json) | Исходный JSON-фрагмент событий (один из двух одинаковых предоставленных файлов). |
| [`analyze.py`](analyze.py) | Загрузка данных в Pandas DataFrame, нормализация, эвристический отбор, агрегация и графики. |
| [`test_analysis.py`](test_analysis.py) | Проверки обработки предоставленного набора. |
| [`requirements.txt`](requirements.txt) | Библиотеки для анализа и визуализации. |
| [`results/windows_normalized.csv`](results/windows_normalized.csv) | Нормализованные Windows-события. |
| [`results/dns_normalized.csv`](results/dns_normalized.csv) | Нормализованные DNS-события. |
| [`results/review_events.csv`](results/review_events.csv) | Отмеченные для дополнительного анализа записи с пояснениями. |
| [`results/review_categories.csv`](results/review_categories.csv) | Распределение отобранных событий по категориям. |
| [`results/top10_observables.csv`](results/top10_observables.csv) | Топ-10 сочетаний индикатора с узлом или DNS-доменом. |
| [`results/analysis.md`](results/analysis.md) | Результаты анализа и интерпретация ограничений. |
| [`results/review_categories.svg`](results/review_categories.svg) | Диаграмма распределения по категориям. |
| [`results/top10_observables.svg`](results/top10_observables.svg) | Диаграмма топ-10 сочетаний. |

## Установка и запуск

Требуется Python 3.10+ и доступ к репозиторию. Из его корневого каталога:

```bash
python -m pip install -r hw11_security_logs/requirements.txt
python hw11_security_logs/analyze.py
```

Для Linux с Fish Shell и уже существующим виртуальным окружением:

```fish
source .venv/bin/activate.fish
python -m pip install -r hw11_security_logs/requirements.txt
python hw11_security_logs/analyze.py
```

Выполнить тесты:

```bash
python -m unittest discover -s hw11_security_logs -p "test_*.py" -v
```

Скрипт также поддерживает другие JSON-выгрузки совместимого формата:

```bash
python hw11_security_logs/analyze.py --input путь/к/botsv1.json --output-dir путь/к/результатам
```

## Метод анализа

1. Из каждого объекта экспорта извлекается вложенная запись `result`, данные разделяются на WinEventLog и DNS, поля нормализуются в отдельные таблицы Pandas. Исходный часовой пояс сохраняется без предположений об UTC.
2. События Windows `EventCode=4703` (изменение прав токена) помечаются **для проверки**, поскольку требуют оценки контекста процесса. `4656` (запрос дескриптора) самостоятельно не считается атакой; успешно выполненные входы `4624` также не маркируются как злонамеренные без дополнительных признаков.
3. Для DNS применяются две прозрачные эвристики: метка `c2`/`beacon` в имени и длинная необычная буквенно-цифровая метка с несколькими цифрами. Обе эвристики могут давать ложные срабатывания и не заменяют репутационную проверку.
4. Формируются обзорная диаграмма и топ-10 по `EventCode + узел` (Windows) либо `DNS + домен`. При равных частотах для видимости обоих источников сначала показываются DNS-индикаторы.

В данной выборке 12 событий Windows `4703` и 2 DNS-запроса отобраны для дополнительной проверки. **Подтверждённых инцидентов на основании этих данных нет.** Все DNS-имена встречаются по одному разу, поэтому оценить аномально высокую частоту запросов невозможно.

## Графики

![Категории для дополнительной проверки](results/review_categories.svg)

![Топ-10 сочетаний индикатора и узла](results/top10_observables.svg)

Подробные числовые результаты и ограничения приведены в [аналитической записке](results/analysis.md).

## Источники по интерпретации Windows-событий

- [Microsoft: Event 4703 — A user right was adjusted](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4703)
- [Microsoft: Event 4656 — A handle to an object was requested](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4656)