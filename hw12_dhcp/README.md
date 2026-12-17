# Форензический анализ дампа DHCP (ДЗ №12)

Анализ небольшого сетевого дампа **HW12_dhcp.pcapng** с использованием Python, PyShark/TShark и Pandas. Скрипт извлекает временные отметки и IP-адреса пакетов, параметры DHCP, сетевые направления и DNS-запросы (если они присутствуют), после чего формирует таблицы и визуализацию.

В приложенном дампе находятся четыре DHCP-пакета, а **DNS-запросов нет**. Поэтому основная визуализация показывает последовательность DHCP-сообщений. Подробные наблюдения — в [отчёте по результатам анализа](results/analysis.md).

## Состав проекта

| Файл | Назначение |
| --- | --- |
| [`HW12_dhcp.pcapng`](HW12_dhcp.pcapng) | Исходный учебный сетевой дамп (1508 байт). |
| [`analyze.py`](analyze.py) | Анализ с PyShark/TShark, нормализация в Pandas и сохранение результатов. |
| [`packet_reader.py`](packet_reader.py) | Ограниченный автономный декодер PCAPNG для проверки учебного дампа без TShark. |
| [`test_analysis.py`](test_analysis.py) | Автоматические тесты декодирования и сохранения результатов. |
| [`requirements.txt`](requirements.txt) | Библиотеки PyShark, Pandas и Matplotlib. |
| [`results/`](results/analysis.md) | CSV/JSON, диаграмма и аналитические выводы. |

## Подготовка окружения

Нужен Python 3.10+ и **TShark** (консольная часть Wireshark). Для CachyOS / Arch Linux:

```fish
sudo pacman -S wireshark-cli
```

В корне репозитория установите Python-зависимости в виртуальном окружении:

```fish
source .venv/bin/activate.fish
python -m pip install -r hw12_dhcp/requirements.txt
```

При отсутствии `.venv` окружение можно создать командой `python -m venv .venv` или `python -m virtualenv .venv` (если установлен `python-virtualenv`). Для чтения **готового** PCAPNG права администратора не нужны.

Проверка наличия TShark:

```fish
tshark --version
```

## Запуск

Из корневого каталога репозитория:

```fish
python hw12_dhcp/analyze.py --backend pyshark
```

Скрипт использует `pyshark.FileCapture(..., keep_packets=False)` и TShark для чтения пакетов. Встроенный парсер выполняет дополнительную нормализацию DHCP-опций для стабильности между версиями TShark.

Если TShark временно недоступен, для **именно этого учебного дампа** предусмотрен автономный вариант:

```fish
python hw12_dhcp/analyze.py --backend stdlib
```

Без параметра `--backend` программа автоматически использует PyShark, если он доступен, иначе автономный парсер (его ограничения описаны в docstring файла `packet_reader.py`).

Пути к входному файлу и каталогу результатов можно задать отдельно:

```fish
python hw12_dhcp/analyze.py --input hw12_dhcp/HW12_dhcp.pcapng --output-dir hw12_dhcp/results
```

## Результаты

![Временная шкала DHCP](results/dhcp_timeline.svg)

| Сообщение | Количество |
| --- | ---: |
| Discover | 1 |
| Offer | 1 |
| Request | 1 |
| ACK | 1 |
| DNS-запросы | 0 |

**DHCP-сервер:** `192.168.0.1`. **Выделяемый адрес:** `192.168.0.10`. **Маска:** `255.255.255.0`. **Аренда:** 3600 секунд. Поле `xid` отличается между парами Discover/Offer и Request/ACK, что учтено в выводах.

В каталоге `results` доступны таблицы `packets.csv`, `dhcp_messages.csv`, `network_flows.csv`, `dns_queries.csv`, сводка `summary.json` и график `dhcp_timeline.svg`. Для промежуточного анализа и построения графика используется Pandas и Matplotlib.

## Тестирование

```fish
python -m unittest discover -s hw12_dhcp -p 'test_*.py' -v
```
