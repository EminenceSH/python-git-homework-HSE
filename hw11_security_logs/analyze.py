"""Analyze a small BOTS v1 export: WinEventLog and DNS, with explainable flags.

All rules identify events for analyst review, NOT confirmed security incidents.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

HERE = Path(__file__).resolve().parent


def load_events(path: Path) -> list[dict]:
    """Accept raw event objects or Splunk export records with a 'result' field."""
    with path.open(encoding='utf-8') as file:
        data = json.load(file)
    if not isinstance(data, list):
        raise ValueError('Ожидался JSON-массив событий')
    rows = []
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f'Некорректная запись JSON под индексом {index}')
        result = item.get('result', item)
        if not isinstance(result, dict):
            raise ValueError(f'Некорректное поле result в записи {index}')
        rows.append({'_row': index, '_offset': item.get('offset', index), **result})
    return rows


def as_string(value) -> str:
    if isinstance(value, list):
        return '; '.join(str(v) for v in value)
    return '' if value is None else str(value)


def timestamp(row: dict) -> str:
    """Keep the source timezone notation (do not assume UTC for DNS)."""
    if row.get('_time'):
        return as_string(row['_time'])
    month_names = {
        'january': '01', 'february': '02', 'march': '03', 'april': '04',
        'may': '05', 'june': '06', 'july': '07', 'august': '08',
        'september': '09', 'october': '10', 'november': '11', 'december': '12',
    }
    month = month_names.get(str(row.get('date_month', '')).lower(), '??')
    if not row.get('date_year'):
        return ''
    return (f"{row['date_year']}-{month}-{int(row.get('date_mday', 0)):02d} "
            f"{int(row.get('date_hour', 0)):02d}:{int(row.get('date_minute', 0)):02d}:"
            f"{int(row.get('date_second', 0)):02d} (local, TZ unknown)")


def dns_review_reason(query_name: str) -> str:
    """Heuristic, not a threat-intelligence lookup or domain reputation check."""
    labels = str(query_name).lower().rstrip('.').split('.')
    if 'c2' in labels or 'beacon' in labels:
        return 'Метка c2/beacon в имени домена (требует проверки)'
    left = labels[0]
    if len(left) >= 8 and sum(char.isdigit() for char in left) >= 3 and any(char.isalpha() for char in left):
        return 'Необычная буквенно-цифровая метка домена (требует проверки)'
    return ''


def build_frames(events: list[dict]) -> tuple[pd.DataFrame, pd.DataFrame]:
    win, dns = [], []
    for row in events:
        code = as_string(row.get('EventCode', '')).strip()
        base = {
            'source_offset': row['_offset'],
            'timestamp_source': timestamp(row),
            'computer': as_string(row.get('ComputerName', '')),
            'event_code': code,
            'log_name': as_string(row.get('LogName', '')),
        }
        if code == 'DNS' or ('QueryName' in row and row.get('TaskCategory') == 'DNS Query'):
            query = as_string(row.get('QueryName', '')).lower().rstrip('.')
            reason = dns_review_reason(query)
            dns.append({
                **base, 'client_ip': as_string(row.get('ClientIP')),
                'query_name': query, 'query_type': as_string(row.get('QueryType')),
                'response_code': as_string(row.get('ResponseCode')),
                'requires_review': bool(reason), 'review_reason': reason,
            })
        elif code.isdigit() or as_string(row.get('sourcetype')).startswith('WinEventLog:'):
            # In this small dataset, EventID 4703 is the monitoring indicator.
            # 4656 alone records a handle request, not a successful attack.
            reason = ('Изменение прав токена (4703); проверить контекст процесса'
                      if code == '4703' else '')
            win.append({
                **base, 'user': as_string(row.get('user')),
                'process_name': as_string(row.get('Process_Name') or row.get('New_Process_Name')),
                'object_name': as_string(row.get('Object_Name')),
                'action': as_string(row.get('action')),
                'requires_review': bool(reason), 'review_reason': reason,
            })
    return pd.DataFrame(win), pd.DataFrame(dns)


def flagged_observables(win: pd.DataFrame, dns: pd.DataFrame) -> pd.DataFrame:
    flagged = []
    for row in win.loc[win['requires_review']].to_dict('records'):
        node = row['computer'].split('.')[0]
        flagged.append({
            'source': 'WinEventLog',
            'category': 'Windows EventID 4703',
            'observable': f'4703 · {node}',
            'source_offset': row['source_offset'],
            'reason': row['review_reason'],
        })
    for row in dns.loc[dns['requires_review']].to_dict('records'):
        category = ('DNS: метка c2/beacon' if 'c2/beacon' in row['review_reason']
                    else 'DNS: нестандартная метка')
        flagged.append({
            'source': 'DNS', 'category': category,
            'observable': f"DNS · {row['query_name']}",
            'source_offset': row['source_offset'],
            'reason': row['review_reason'],
        })
    return pd.DataFrame(flagged)


def plot_bar(data: pd.DataFrame, column: str, title: str, path: Path) -> None:
    """Plot counts without inventing categories or artificially filling to ten."""
    sns.set_theme(style='whitegrid', font='DejaVu Sans')
    if data.empty:
        return
    ordered = data.iloc[::-1].copy()
    fig, ax = plt.subplots(figsize=(11.5, max(3.2, 0.53 * len(ordered) + 1.8)))
    sns.barplot(data=ordered, x='count', y=column, hue=column, ax=ax, orient='h', errorbar=None, dodge=False, legend=False)
    for container in ax.containers:
        ax.bar_label(container, padding=4, fmt='%d')
    ax.set_xlabel('Количество отмеченных событий')
    ax.set_ylabel('')
    ax.set_title(title, fontsize=12, pad=12)
    ax.set_xlim(0, max(2, float(ordered['count'].max()) * 1.23))
    fig.tight_layout()
    fig.savefig(path, format='svg', bbox_inches='tight')
    plt.close(fig)


def make_report(win: pd.DataFrame, dns: pd.DataFrame, flags: pd.DataFrame,
                cats: pd.DataFrame, top: pd.DataFrame) -> str:
    codes = win['event_code'].value_counts()
    codes_md = '\n'.join(f'| {key} | {int(val)} |' for key, val in codes.items())
    dns_md = '\n'.join(f"| {r['query_name']} | {r['response_code']} | "
                       f"{'Нужна проверка' if r['requires_review'] else 'Не отмечен'} |"
                       for r in dns.to_dict('records'))
    cat_md = '\n'.join(f"| {r['category']} | {int(r['count'])} |"
                       for r in cats.to_dict('records'))
    return f'''# Анализ журналов WinEventLog и DNS (BOTS v1, учебная выборка)

## Источник и подготовка

В файле \\`botsv1.json\\` находятся {len(win) + len(dns)} записей формата экспорта Splunk: {len(win)} записей WinEventLog и {len(dns)} записи DNS. Выгрузка представляет собой **небольшой фрагмент**, а не весь BOTS v1. Два исходных пользовательских JSON оказались идентичными — анализировался один набор без удвоения записей.

Программа извлекает вложенный объект \\`result\\`, приводит \\`EventCode\\` к текстовому виду, отдельно формирует нормализованные таблицы Windows и DNS, сохраняет идентификатор записи \\`offset\\`. Исходные временные обозначения сохранены без искусственного приведения к UTC (часовой пояс DNS не задан).

## WinEventLog

| EventID | Количество |
| --- | ---: |
{codes_md}

Для проверки отобраны **{int(win['requires_review'].sum())} событий EventID 4703**, связанных с изменением прав токена. По исходным полям это деятельность \\`NT AUTHORITY\\SYSTEM\\` и штатных процессов. Такие события сами по себе не доказывают повышения привилегий злоумышленником — необходимо сопоставление процессов, учётных записей и других журналов.

Зафиксировано также **{int((win['event_code']=='4656').sum())} событие 4656** (запрос дескриптора к объекту), но оно **не классифицировано как подозрительное автоматически**: запрос к каталогу \\`C:\\Windows\\diagnostics\\system\\Apps\\` связан с \\`cleanmgr.exe\\` и не подтверждает нарушение безопасности. Событий ошибочного входа 4625 в данном фрагменте нет.

## DNS

| Запрос | Код ответа | Оценка |
| --- | --- | --- |
{dns_md}

- \\`google.com\\`: нет признаков подозрительности по выбранным эвристикам.
- \\`ajd92jd9d.com\\`: нестандартная буквенно-цифровая метка; **индикатор для дополнительной проверки**, но не подтверждение вредоносности.
- \\`c2.maliciousdomain.com\\`: метка \\`c2\\` может указывать на инфраструктуру управления, однако совпадение строки с этим шаблоном **не является доказательством** C2-активности.

Все DNS-имена встречаются в этом фрагменте **по одному разу**: оценить повторяемость запросов или достоверно назвать домены редкими по статистике всей сети нельзя. Сетевые обращения и внешние репутационные проверки не выполнялись.

## Сводка индикаторов, требующих проверки

| Категория | Количество |
| --- | ---: |
{cat_md}
| **Всего** | **{len(flags)}** |

![Категории отмеченных событий](review_categories.svg)

## Топ-10 сочетаний индикатора и узла

![10 наиболее распространённых сочетаний](top10_observables.svg)

Группировка выполнена по **EventID + имя узла** для Windows и **домен** для DNS. Всего уникальных сочетаний: **{flags['observable'].nunique()}**; в график включены первые **{len(top)}**. При равной частоте для наглядности сначала показаны DNS-индикаторы, затем Windows; внутри источника — сортировка по названию. График отражает частоту **отмеченных индикаторов**, не число подтверждённых атак.

## Заключение

В представленной выборке **{len(flags)} событий** отмечены для дополнительного анализа ({int(win['requires_review'].sum())} Windows, {int(dns['requires_review'].sum())} DNS). Это **не подтверждённые инциденты**. Для дальнейшего расследования требуются более длинный временной интервал, данные об учётных записях, контекст процессов и независимая оценка DNS-доменов.
'''.replace('\\`', '`')


def analyze(input_path: Path, output_dir: Path) -> dict:
    events = load_events(input_path)
    win, dns = build_frames(events)
    if win.empty or dns.empty:
        raise ValueError('Не найдены оба требуемых типа журналов: WinEventLog и DNS')
    flags = flagged_observables(win, dns)
    if flags.empty:
        raise ValueError('Не обнаружены события для дополнительного анализа')
    output_dir.mkdir(parents=True, exist_ok=True)
    win.to_csv(output_dir / 'windows_normalized.csv', index=False, encoding='utf-8')
    dns.to_csv(output_dir / 'dns_normalized.csv', index=False, encoding='utf-8')
    flags.to_csv(output_dir / 'review_events.csv', index=False, encoding='utf-8')

    counts = Counter(flags['category'])
    categories = (pd.DataFrame([{'category': k, 'count': v} for k, v in counts.items()])
                  .sort_values(['count', 'category'], ascending=[False, True])
                  .reset_index(drop=True))
    categories.to_csv(output_dir / 'review_categories.csv', index=False, encoding='utf-8')
    top = (flags.groupby(['observable', 'source']).size().rename('count')
           .reset_index()
           .assign(source_priority=lambda df: df['source'].map({'DNS': 0, 'WinEventLog': 1}))
           .sort_values(['count', 'source_priority', 'observable'],
                        ascending=[False, True, True])
           .head(10)[['observable', 'count']].reset_index(drop=True))
    top.to_csv(output_dir / 'top10_observables.csv', index=False, encoding='utf-8')
    plot_bar(categories, 'category', 'Отмеченные события: сводка по категориям',
             output_dir / 'review_categories.svg')
    plot_bar(top, 'observable', 'Топ-10 сочетаний индикатора и узла / домена',
             output_dir / 'top10_observables.svg')
    (output_dir / 'analysis.md').write_text(
        make_report(win, dns, flags, categories, top), encoding='utf-8'
    )
    return {'events': len(events), 'windows': len(win), 'dns': len(dns),
            'windows_flagged': int(win['requires_review'].sum()),
            'dns_flagged': int(dns['requires_review'].sum()),
            'unique_observables': int(flags['observable'].nunique()),
            'top10': len(top)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=HERE / 'botsv1.json')
    parser.add_argument('--output-dir', type=Path, default=HERE / 'results')
    args = parser.parse_args()
    try:
        result = analyze(args.input, args.output_dir)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.exit(1, f'Ошибка анализа: {error}\n')
    for name, value in result.items():
        print(f'{name}: {value}')
    print(f'Результаты сохранены: {args.output_dir}')


if __name__ == '__main__':
    main()