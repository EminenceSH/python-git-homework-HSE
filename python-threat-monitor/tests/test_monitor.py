import json
import tempfile
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import monitor


class MonitorTests(unittest.TestCase):
    def test_suricata_valid_and_invalid_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "eve.json"
            log.write_text(
                '{"event_type":"alert","src_ip":"203.0.113.1"}\n'
                'broken\n'
                '{"event_type":"dns","src_ip":"203.0.113.1","dns":{"type":"query"}}\n'
                '{"event_type":"dns","src_ip":"203.0.113.1","dns":{"type":"answer"}}\n',
                encoding="utf-8",
            )
            events, meta = monitor.load_suricata(log)
            self.assertEqual(meta["status"], "partial")
            self.assertEqual(meta["skipped_rows"], 1)
            self.assertEqual(monitor.aggregate_events(events)["203.0.113.1"],
                             {"events": 3, "alerts": 1, "dns_queries": 1})

    def test_missing_log_preserves_demo_source(self):
        with tempfile.TemporaryDirectory() as folder:
            events, meta = monitor.load_suricata(Path(folder) / "missing.json")
            self.assertEqual(events, [])
            self.assertEqual(meta["status"], "unavailable")
            vt = {"203.0.113.1": {"malicious": 4, "suspicious": 0, "status": "ok"}}
            findings = monitor.analyze({}, vt, 5)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["risk_score"], 40)

    def test_risk_boundaries_and_cap(self):
        for alerts, dns, malicious, suspicious, score, level in [
            (0, 0, 0, 0, 0, "low"),
            (2, 5, 0, 0, 25, "medium"),
            (5, 0, 0, 0, 50, "high"),
            (5, 0, 2, 1, 75, "critical"),
            (100, 100, 100, 100, 100, "critical"),
        ]:
            with self.subTest(score=score):
                self.assertEqual(monitor.calculate_risk(alerts, dns, malicious, suspicious, 5),
                                 (score, level))

    def test_correlation_and_filter(self):
        logs = {"203.0.113.1": {"events": 6, "alerts": 1, "dns_queries": 5},
                "203.0.113.2": {"events": 1, "alerts": 0, "dns_queries": 1}}
        vt = {"203.0.113.1": {"malicious": 3, "suspicious": 1, "status": "ok"},
              "203.0.113.2": {"malicious": 0, "suspicious": 0, "status": "ok"}}
        result = monitor.analyze(logs, vt, 5)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ip"], "203.0.113.1")
        self.assertTrue(result[0]["correlated"])
        self.assertEqual(result[0]["risk_score"], 50)
        self.assertEqual(result[0]["risk_level"], "high")

    def test_unknown_reputation(self):
        result = monitor.analyze(
            {"203.0.113.1": {"events": 5, "alerts": 0, "dns_queries": 5}},
            {"203.0.113.1": monitor.unavailable("timeout")}, 5)
        self.assertIsNone(result[0]["vt_malicious"])
        self.assertFalse(result[0]["correlated"])
        self.assertEqual(result[0]["risk_score"], 5)

    @patch("monitor.requests.get")
    def test_api_success_and_request_budget(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 3, "suspicious": 1}}}
        }
        result, calls = monitor.query_vt(["1.1.1.1", "8.8.8.8"], "test-key", 5, 1)
        self.assertEqual(calls, 1)
        self.assertEqual(result["1.1.1.1"]["malicious"], 3)
        self.assertEqual(result["8.8.8.8"]["status"], "request_budget")
        get.assert_called_once_with(monitor.VT_URL + "1.1.1.1",
                                    headers={"x-apikey": "test-key"}, timeout=5)

    @patch("monitor.requests.get")
    def test_rate_limit_stops_further_requests(self, get):
        get.return_value = Mock(status_code=429)
        result, calls = monitor.query_vt(["1.1.1.1", "8.8.8.8"], "test-key", 5, 4)
        self.assertEqual(calls, 1)
        self.assertEqual(result["8.8.8.8"]["status"], "rate_limited")

    @patch("monitor.requests.get")
    def test_timeout_and_connection_error(self, get):
        get.side_effect = [requests.Timeout(), requests.ConnectionError()]
        result, calls = monitor.query_vt(["1.1.1.1", "8.8.8.8"], "test-key", 5, 4)
        self.assertEqual(calls, 2)
        self.assertEqual(result["1.1.1.1"]["status"], "timeout")
        self.assertEqual(result["8.8.8.8"]["status"], "network_error")

    @patch("monitor.requests.get")
    def test_private_and_test_ips_not_sent(self, get):
        result, calls = monitor.query_vt(["192.168.1.1", "203.0.113.10"], "test-key", 5, 4)
        self.assertEqual(calls, 0)
        self.assertEqual(result["203.0.113.10"]["status"], "non_public_ip")
        get.assert_not_called()

    @patch("monitor.requests.post")
    def test_telegram_notification(self, post):
        post.return_value = Mock(status_code=200)
        post.return_value.json.return_value = {"ok": True}
        status = monitor.notify_telegram("test", "example-token", "123", 5)
        self.assertEqual(status, "sent")
        self.assertEqual(post.call_args.kwargs["json"]["text"], "test")

    def test_reactions_by_level(self):
        rows = [{"ip": "192.0.2.1", "risk_level": level, "risk_score": score}
                for level, score in zip(monitor.LEVELS, (10, 30, 60, 90))]
        monitor.react(rows, {}, notify=False)
        self.assertEqual([row["action"] for row in rows],
                         ["log_only", "review", "notify", "simulated_block_and_notify"])

    def test_demo_outputs(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            subprocess.run([sys.executable, str(monitor.ROOT / "monitor.py"), "--mode", "demo", "--output-dir", str(out)], check=True, capture_output=True)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["metadata"]["findings_count"], 4)
            self.assertEqual(report["metadata"]["virustotal"]["ips_checked"], 5)
            self.assertEqual([x["risk_level"] for x in report["findings"]],
                             ["critical", "high", "medium", "low"])
            for name in ("top_ips.png", "risk_distribution.png"):
                self.assertEqual((out / name).read_bytes()[:8], b"\x89PNG\r\n\x1a\n")


if __name__ == "__main__":
    unittest.main()
