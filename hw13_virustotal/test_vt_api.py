"""Tests for the mock API response, authorization and command-line workflow."""

import contextlib
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import requests

from mock_server import DEMO_API_KEY, DEMO_HASH, running_mock_server
from vt_api import format_scan_statistics, get_file_report, main


class VirusTotalApiTests(unittest.TestCase):
    def test_authorized_mock_http_request(self):
        with running_mock_server() as base_url:
            report = get_file_report(DEMO_HASH, DEMO_API_KEY, base_url)
        self.assertEqual(report["data"]["id"], DEMO_HASH)
        self.assertEqual(report["data"]["attributes"]["last_analysis_stats"]["malicious"], 3)
        self.assertEqual(report["meta"]["source"], "local_mock_server")

    def test_missing_api_header_is_rejected(self):
        with running_mock_server() as base_url:
            response = requests.get(f"{base_url}/api/v3/files/{DEMO_HASH}", timeout=5)
        self.assertEqual(response.status_code, 401)

    def test_wrong_api_key_is_rejected(self):
        with running_mock_server() as base_url:
            with self.assertRaises(requests.HTTPError) as caught:
                get_file_report(DEMO_HASH, "NOT_THE_DEMO_KEY", base_url)
        self.assertEqual(caught.exception.response.status_code, 401)

    def test_unknown_hash_is_404(self):
        with running_mock_server() as base_url:
            with self.assertRaises(requests.HTTPError) as caught:
                get_file_report("0" * 32, DEMO_API_KEY, base_url)
        self.assertEqual(caught.exception.response.status_code, 404)

    def test_invalid_hash_fails_without_request(self):
        with patch("requests.get", side_effect=AssertionError("network call")):
            with self.assertRaises(ValueError):
                get_file_report("not_a_hash", DEMO_API_KEY, "https://example.test")

    def test_stats_are_presented(self):
        with running_mock_server() as base_url:
            report = get_file_report(DEMO_HASH, DEMO_API_KEY, base_url)
        message = format_scan_statistics(report)
        self.assertIn("Вредоносных детектов: 3", message)
        self.assertIn("Подозрительных: 1", message)

    def test_mock_cli_saves_json(self):
        with tempfile.TemporaryDirectory() as directory:
            file_path = Path(directory) / "reply.json"
            stdout = StringIO()
            with contextlib.redirect_stdout(stdout):
                status = main(["--mode", "mock", "--output", str(file_path)])
            self.assertEqual(status, 0)
            result = json.loads(file_path.read_text(encoding="utf-8"))
            self.assertEqual(result["data"]["type"], "file")
            self.assertIn("СИНТЕТИЧЕСКАЯ", stdout.getvalue())
            self.assertNotIn(DEMO_API_KEY, stdout.getvalue())

    def test_live_cli_requires_secret_key(self):
        stderr = StringIO()
        with patch.dict(os.environ, {"VT_API_KEY": ""}):
            with contextlib.redirect_stderr(stderr):
                status = main(["--mode", "live"])
        self.assertEqual(status, 1)
        self.assertIn("VT_API_KEY", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
