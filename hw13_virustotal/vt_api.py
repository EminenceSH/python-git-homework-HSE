"""ДЗ №13: запрос JSON-отчёта по хэшу файла к VirusTotal API v3.

Локальная демонстрация без ключа и внешней сети:
    python hw13_virustotal/vt_api.py --mode mock

Реальный запрос к VirusTotal (требуется ключ VT_API_KEY в окружении):
    python hw13_virustotal/vt_api.py --mode live

Для реального запроса используйте только общедоступный учебный хэш.
Не публикуйте API-ключ в исходном коде и не загружайте личные файлы.
"""

import argparse
import json
import os
from pathlib import Path
import re
import sys

import requests

from mock_server import DEMO_API_KEY, DEMO_HASH, running_mock_server

ROOT = Path(__file__).resolve().parent
VIRUSTOTAL_URL = "https://www.virustotal.com"
HASH_PATTERN = re.compile(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\Z")


def get_file_report(file_hash: str, api_key: str, base_url: str,
                    timeout: int = 15) -> dict:
    """Request a file report as JSON, authenticating with the x-apikey header."""
    if not HASH_PATTERN.fullmatch(file_hash):
        raise ValueError("File identifier must be MD5, SHA-1, or SHA-256 in hexadecimal")
    if not api_key:
        raise ValueError("API key is missing")
    url = f"{base_url.rstrip('/')}/api/v3/files/{file_hash.lower()}"
    response = requests.get(
        url,
        headers={"x-apikey": api_key, "accept": "application/json"},
        timeout=timeout,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        raise ValueError("Unexpected API response: missing data object")
    return payload


def format_scan_statistics(payload: dict) -> str:
    """Present the fields featured in the webinar, without assuming they exist."""
    stats = (payload.get("data", {}).get("attributes", {})
             .get("last_analysis_stats", {}))
    if not isinstance(stats, dict) or not stats:
        return "Статистика последнего анализа отсутствует в ответе."
    labels = (("malicious", "Вредоносных детектов"),
              ("suspicious", "Подозрительных"),
              ("harmless", "Безопасных"),
              ("undetected", "Неопределённых"))
    return "\n".join(f"{label}: {stats.get(key, 'нет данных')}" for key, label in labels)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("mock", "live"), default="mock",
                        help="mock: локальный тест; live: настоящий VirusTotal API")
    parser.add_argument("--hash", default=DEMO_HASH,
                        help="MD5, SHA-1 или SHA-256 (по умолчанию учебный MD5 из вебинара)")
    parser.add_argument("--output", type=Path,
                        help="путь для сохранения полученного JSON")
    args = parser.parse_args(argv)

    output = args.output or ROOT / "results" / (
        "response_mock.json" if args.mode == "mock" else "response_live.json")

    try:
        if args.mode == "mock":
            with running_mock_server() as base_url:
                payload = get_file_report(args.hash, DEMO_API_KEY, base_url)
            print("Режим: локальный mock-сервер (имитация API, без внешнего запроса)")
            print("Статистика СИНТЕТИЧЕСКАЯ, не является результатом VirusTotal.")
        else:
            api_key = os.getenv("VT_API_KEY", "").strip()
            if not api_key:
                raise ValueError("VT_API_KEY не задан. Установите ключ VirusTotal в окружении.")
            payload = get_file_report(args.hash, api_key, VIRUSTOTAL_URL)
            print("Режим: реальный запрос к VirusTotal API v3")
    except requests.exceptions.HTTPError as error:
        code = error.response.status_code if error.response is not None else "unknown"
        print(f"HTTP-ошибка API: {code}", file=sys.stderr)
        if code == 401:
            print("Проверьте API-ключ.", file=sys.stderr)
        elif code == 429:
            print("Превышена квота API; повторите позже.", file=sys.stderr)
        return 1
    except (requests.exceptions.RequestException, ValueError, OSError) as error:
        print(f"Ошибка запроса: {error}", file=sys.stderr)
        return 1

    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        output.write_text(serialized, encoding="utf-8")
    except OSError as error:
        print(f"Не удалось сохранить JSON: {error}", file=sys.stderr)
        return 1

    print("\nJSON-ответ API:")
    print(serialized, end="")
    print("\nСтатистика анализа файла:")
    print(format_scan_statistics(payload))
    print(f"\nРезультат сохранён: {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
