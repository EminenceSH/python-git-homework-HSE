"""Анализ событий Suricata и репутации IP-адресов VirusTotal."""
import argparse
import ipaddress
import json
import logging
import os
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests

ROOT = Path(__file__).resolve().parent
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
LEVELS = ("low", "medium", "high", "critical")
COLORS = ("#64748b", "#d4a72c", "#e36c35", "#c93447")


def load_config(path):
    """Настройки по умолчанию берутся из опубликованного примера."""
    config = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
    path = Path(path)
    if path.is_file():
        try:
            overrides = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(overrides, dict):
                raise ValueError("ожидался JSON-объект")
            config.update(overrides)
        except (OSError, ValueError):
            logging.warning("Не удалось прочитать конфигурацию: используется пример.")
    return config


def init_logging(output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(output_dir / "monitor.log", encoding="utf-8"),
        ],
        force=True,
    )


def normalize_ip(value):
    """Проверка IP и приведение к единому представлению."""
    try:
        if not isinstance(value, str):
            return None
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def load_suricata(path):
    """Чтение EVE JSONL: повреждённые строки пропускаются."""
    events = []
    skipped = 0
    status = "ok"
    try:
        with Path(path).open(encoding="utf-8", errors="replace") as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        raise ValueError("not an object")
                    ip = normalize_ip(event.get("src_ip"))
                    if not ip or not isinstance(event.get("event_type"), str):
                        raise ValueError("invalid event")
                    dns = event.get("dns")
                    events.append({
                        "ip": ip,
                        "alert": int(event["event_type"] == "alert"),
                        "dns": int(event["event_type"] == "dns"
                                   and isinstance(dns, dict)
                                   and dns.get("type") == "query"),
                    })
                except (ValueError, TypeError):
                    skipped += 1
                    logging.warning("Некорректная строка EVE: %d", number)
    except OSError:
        logging.warning("Не удалось прочитать лог %s", path)
        status = "unavailable"
    if skipped and status == "ok":
        status = "partial" if events else "unavailable"
    logging.info("Suricata: %d событий, пропущено %d строк", len(events), skipped)
    return events, {"status": status, "valid_events": len(events), "skipped_rows": skipped}


def aggregate_events(events):
    """Подсчёт сетевых событий, IDS-алертов и DNS-запросов по IP."""
    if not events:
        return {}
    df = pd.DataFrame(events)
    summary = df.groupby("ip").agg(
        events=("ip", "size"), alerts=("alert", "sum"), dns_queries=("dns", "sum")
    )
    return summary.to_dict(orient="index")


def parse_vt_response(payload):
    """Обработка стандартной структуры ответа VirusTotal API v3."""
    stats = payload["data"]["attributes"]["last_analysis_stats"]
    malicious = stats["malicious"]
    suspicious = stats["suspicious"]
    if any(type(n) is not int or n < 0 for n in (malicious, suspicious)):
        raise ValueError("invalid analysis_stats")
    return {"malicious": malicious, "suspicious": suspicious, "status": "ok"}


def unavailable(status):
    return {"malicious": None, "suspicious": None, "status": status}


def load_demo(path):
    """Независимый набор вымышленных ответов формата VT API v3."""
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("expected object")
    except (OSError, ValueError):
        logging.warning("Демонстрационные ответы VirusTotal недоступны.")
        return {}
    results = {}
    for value, payload in raw.items():
        ip = normalize_ip(value)
        if ip is None:
            continue
        try:
            results[ip] = parse_vt_response(payload)
        except (KeyError, TypeError, ValueError):
            logging.warning("Некорректные демонстрационные данные для %s", ip)
            results[ip] = unavailable("invalid_response")
    return results


def query_vt(ips, api_key, timeout, max_requests):
    """Запросы к реальному API с контролем лимита и обработкой ошибок."""
    results = {}
    attempts = 0
    stop_reason = None
    for ip in ips:
        if not ipaddress.ip_address(ip).is_global:
            results[ip] = unavailable("non_public_ip")
            continue
        if not api_key:
            results[ip] = unavailable("missing_api_key")
            continue
        if stop_reason:
            results[ip] = unavailable(stop_reason)
            continue
        if attempts >= max_requests:
            results[ip] = unavailable("request_budget")
            continue
        attempts += 1
        try:
            response = requests.get(VT_URL + ip, headers={"x-apikey": api_key},
                                    timeout=timeout)
            if response.status_code == 429:
                stop_reason = "rate_limited"
                logging.warning("VirusTotal: HTTP 429; дальнейшие запросы пропущены.")
                results[ip] = unavailable(stop_reason)
                continue
            if response.status_code in (401, 403):
                stop_reason = "authentication_failed"
                logging.warning("VirusTotal: ошибка авторизации HTTP %d", response.status_code)
                results[ip] = unavailable(stop_reason)
                continue
            if response.status_code != 200:
                logging.warning("VirusTotal: HTTP %d для %s", response.status_code, ip)
                results[ip] = unavailable("http_" + str(response.status_code))
                continue
            results[ip] = parse_vt_response(response.json())
        except requests.Timeout:
            logging.warning("VirusTotal: истекло время ожидания для %s", ip)
            results[ip] = unavailable("timeout")
        except requests.RequestException:
            logging.warning("VirusTotal: сетевая ошибка для %s", ip)
            results[ip] = unavailable("network_error")
        except (KeyError, TypeError, ValueError):
            logging.warning("VirusTotal: некорректный ответ для %s", ip)
            results[ip] = unavailable("invalid_response")
    if attempts == 0:
        logging.warning("Запросы к VirusTotal не выполнены: проверьте ключ и список IP.")
    return results, attempts


def calculate_risk(alerts, dns_queries, malicious, suspicious, dns_threshold):
    """Ограниченная шкала 0–100; неизвестная репутация не равна чистой."""
    log_score = min(50, 10 * alerts + 5 * (dns_queries // dns_threshold))
    vt_score = min(50, 10 * (malicious or 0) + 5 * (suspicious or 0))
    score = log_score + vt_score
    level = ("critical" if score >= 75 else "high" if score >= 50
             else "medium" if score >= 25 else "low")
    return score, level


def analyze(log_summary, vt_results, dns_threshold):
    """Корреляция по IP: отбираются индикаторы, требующие внимания."""
    findings = []
    for ip in sorted(set(log_summary) | set(vt_results)):
        local = log_summary.get(ip, {"events": 0, "alerts": 0, "dns_queries": 0})
        vt = vt_results.get(ip, unavailable("not_checked"))
        reasons = []
        if local["alerts"]:
            reasons.append("suricata_alert")
        if local["dns_queries"] >= dns_threshold:
            reasons.append("frequent_dns")
        if (vt["malicious"] or 0) + (vt["suspicious"] or 0) > 0:
            reasons.append("virustotal_detection")
        if not reasons:
            continue
        score, level = calculate_risk(local["alerts"], local["dns_queries"],
                                      vt["malicious"], vt["suspicious"], dns_threshold)
        findings.append({
            "ip": ip,
            **{name: int(value) for name, value in local.items()},
            "vt_malicious": vt["malicious"],
            "vt_suspicious": vt["suspicious"],
            "vt_status": vt["status"],
            "correlated": ip in log_summary and vt["status"] == "ok",
            "risk_score": score,
            "risk_level": level,
            "reasons": reasons,
        })
    return sorted(findings, key=lambda row: (-row["risk_score"], row["ip"]))


def notify_telegram(message, token, chat_id, timeout):
    """Отправка текста в Telegram только при явном включении уведомлений."""
    if not token or not chat_id:
        logging.warning("Telegram не настроен: уведомление осталось в консоли.")
        return "not_configured"
    try:
        response = requests.post(
            "https://api.telegram.org/bot" + token + "/sendMessage",
            json={"chat_id": chat_id, "text": message}, timeout=timeout,
        )
        if response.status_code == 200 and response.json().get("ok") is True:
            return "sent"
        logging.warning("Telegram: отправка не подтверждена (HTTP %d).", response.status_code)
    except (requests.RequestException, ValueError, AttributeError):
        # Не журналируем исключение целиком: URL содержит токен бота.
        logging.warning("Telegram: не удалось отправить уведомление.")
    return "failed"


def react(findings, config, notify=False):
    for row in findings:
        level = row["risk_level"]
        message = "{}: риск {} ({}/100)".format(row["ip"], level, row["risk_score"])
        if level == "critical":
            row["action"] = "simulated_block_and_notify"
            print("[ИМИТАЦИЯ БЛОКИРОВКИ]", message)
        elif level == "high":
            row["action"] = "notify"
            print("[УВЕДОМЛЕНИЕ]", message)
        elif level == "medium":
            row["action"] = "review"
            print("[ПРОВЕРИТЬ]", message)
        else:
            row["action"] = "log_only"
        logging.info("%s: %s", row["action"], message)
        if level in ("critical", "high"):
            row["notification"] = (
                notify_telegram(message, config["telegram_bot_token"],
                                config["telegram_chat_id"], config["api_timeout"])
                if notify else "console_only"
            )
        else:
            row["notification"] = "not_required"


def write_reports(findings, metadata, output_dir, report_format):
    report = {"metadata": metadata, "findings": findings}
    if report_format == "json":
        path = output_dir / "report.json"
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    else:
        columns = ["ip", "events", "alerts", "dns_queries", "vt_malicious",
                   "vt_suspicious", "vt_status", "correlated", "risk_score",
                   "risk_level", "reasons", "action", "notification"]
        records = [{**row, "reasons": ";".join(row["reasons"])} for row in findings]
        pd.DataFrame(records, columns=columns).to_csv(
            output_dir / "report.csv", index=False, encoding="utf-8")
        (output_dir / "metadata.json").write_text(
            json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def plot_reports(findings, output_dir, mode):
    subtitle = "DEMO — Synthetic data" if mode == "demo" else "LIVE — Available data"
    top = findings[:5][::-1]
    fig, ax = plt.subplots(figsize=(8, 4.5))
    if top:
        bars = ax.barh([r["ip"] for r in top], [r["risk_score"] for r in top],
                       color=[COLORS[LEVELS.index(r["risk_level"])] for r in top])
        ax.bar_label(bars, padding=4)
    else:
        ax.text(.5, .5, "No findings", transform=ax.transAxes, ha="center", va="center")
    ax.set_xlim(0, 110)
    ax.set_xlabel("Risk score (0–100)")
    ax.set_title("Top 5 IP addresses by risk\n" + subtitle)
    ax.grid(axis="x", alpha=.2)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(output_dir / "top_ips.png", dpi=160)
    plt.close(fig)

    count = pd.Series([r["risk_level"] for r in findings], dtype="object").value_counts()
    fig, ax = plt.subplots(figsize=(8, 4.5))
    values = [int(count.get(level, 0)) for level in LEVELS]
    bars = ax.bar([level.title() for level in LEVELS], values, color=COLORS)
    ax.bar_label(bars, padding=4)
    ax.set_ylim(0, max(values + [1]) + 1)
    ax.set_ylabel("Number of findings")
    ax.set_title("Risk level distribution\n" + subtitle)
    ax.grid(axis="y", alpha=.2)
    ax.set_axisbelow(True)
    ax.yaxis.get_major_locator().set_params(integer=True)
    fig.tight_layout()
    fig.savefig(output_dir / "risk_distribution.png", dpi=160)
    plt.close(fig)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    parser.add_argument("--logs", type=Path)
    parser.add_argument("--demo-data", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--dns-threshold", type=int)
    parser.add_argument("--format", choices=("json", "csv"))
    parser.add_argument("--mode", choices=("demo", "live"), default="demo")
    parser.add_argument("--notify", action="store_true", help="Отправлять в Telegram (только live).")
    args = parser.parse_args(argv)
    config = load_config(args.config)
    # Переменные окружения приоритетнее файла конфигурации.
    for field in ("api_key", "telegram_bot_token", "telegram_chat_id"):
        config[field] = os.environ.get(
            "VT_API_KEY" if field == "api_key" else field.upper(), config[field])
    output_dir = args.output_dir or ROOT / config["output_dir"]
    logs = args.logs or ROOT / config["logs"]
    demo_data = args.demo_data or ROOT / config["demo_data"]
    report_format = args.format or config["report_format"]
    dns_threshold = args.dns_threshold if args.dns_threshold is not None else config["dns_threshold"]
    if (type(dns_threshold) is not int or dns_threshold < 1
            or type(config["max_api_requests"]) is not int or config["max_api_requests"] < 1
            or not isinstance(config["api_timeout"], (float, int))
            or config["api_timeout"] <= 0 or report_format not in ("json", "csv")
            or not isinstance(config["watchlist"], list)):
        parser.error("Некорректные пороги, формат или список IP в настройках.")
    init_logging(output_dir)
    logging.info("Режим: %s", args.mode)
    events, log_meta = load_suricata(logs)
    summary = aggregate_events(events)
    watchlist = {ip for value in config["watchlist"] if (ip := normalize_ip(value))}
    attempts = 0
    if args.mode == "demo":
        vt = load_demo(demo_data)
        for ip in set(summary) | watchlist:
            vt.setdefault(ip, unavailable("not_in_demo"))
    else:
        # При ограниченном бюджете первыми проверяем IP с большим числом алертов.
        ips = sorted(set(summary) | watchlist,
                     key=lambda ip: (-summary.get(ip, {}).get("alerts", 0), ip))
        vt, attempts = query_vt(ips, config["api_key"],
                                config["api_timeout"], config["max_api_requests"])
    findings = analyze(summary, vt, dns_threshold)
    react(findings, config, notify=args.notify and args.mode == "live")
    checked = sum(row["status"] == "ok" for row in vt.values())
    unknown = len(vt) - checked
    metadata = {
        "mode": args.mode,
        "synthetic_vt_data": args.mode == "demo",
        "dns_threshold": dns_threshold,
        "suricata": log_meta,
        "virustotal": {
            "status": "ok" if checked and not unknown else "partial" if checked else "unavailable",
            "requests_attempted": attempts, "ips_checked": checked,
            "ips_without_result": unknown, "statuses_by_ip": {
                ip: record["status"] for ip, record in sorted(vt.items())
            },
        },
        "ips_observed": len(summary),
        "findings_count": len(findings),
        "risk_is_lower_bound_if_source_unavailable": True,
    }
    write_reports(findings, metadata, output_dir, report_format)
    plot_reports(findings, output_dir, args.mode)
    logging.info("Найдено потенциальных угроз: %d; проверено IP: %d", len(findings), checked)
    logging.info("Отчёт и графики: %s", output_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
