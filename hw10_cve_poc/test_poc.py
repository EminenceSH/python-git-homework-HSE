"""Unit tests for the safe offline PoC."""

import contextlib
from io import StringIO
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlsplit

from poc import build_demo_request, main


class OfflinePoCTests(TestCase):
    def test_request_is_constructed_with_get(self):
        request = build_demo_request()
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(urlsplit(request.full_url).hostname, "example.invalid")
        self.assertIn(".%2e", urlsplit(request.full_url).path)

    def test_simulation_has_no_network_and_never_claims_detection(self):
        output = StringIO()
        with patch("socket.socket.connect", side_effect=AssertionError("Network called")):
            with contextlib.redirect_stdout(output):
                main()
        text = output.getvalue()
        self.assertIn("Потенциальная атака", text)
        self.assertIn("Запрос не отправлен", text)
        self.assertIn("уязвимость не подтверждена", text)
