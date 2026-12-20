"""Tests based on the exact four-packet educational capture, with no network access."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from analyze import decode_with_pyshark, make_outputs
from packet_reader import _dns_name, read_pcapng

ROOT = Path(__file__).resolve().parent


class CaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = read_pcapng(ROOT / 'HW12_dhcp.pcapng')

    def test_exact_capture_and_dhcp_sequence(self):
        self.assertEqual(len(self.rows), 4)
        self.assertEqual([r['protocol'] for r in self.rows], ['DHCP'] * 4)
        self.assertEqual([r['dhcp_type'] for r in self.rows],
                         ['Discover', 'Offer', 'Request', 'ACK'])

    def test_transaction_ids_and_lease(self):
        self.assertEqual([r['xid'] for r in self.rows],
                         ['0x00003d1d'] * 2 + ['0x00003d1e'] * 2)
        self.assertEqual(self.rows[1]['offered_ip'], '192.168.0.10')
        self.assertEqual(self.rows[3]['lease_seconds'], 3600)
        self.assertEqual(self.rows[1]['subnet_mask'], '255.255.255.0')
        self.assertEqual(self.rows[0]['client_mac'], '00:0b:82:01:fc:42')

    def test_no_dns_queries_or_tcp_sessions(self):
        self.assertFalse(any(row['dns_query'] for row in self.rows))
        self.assertFalse(any(row['protocol'] == 'TCP' for row in self.rows))

    def test_dns_name_decoder_on_synthetic_packet(self):
        self.assertEqual(_dns_name(b'\x03www\x07example\x03org\x00', 0),
                         'www.example.org')

    def test_pyshark_uses_explicit_event_loop(self):
        capture = MagicMock()
        packets = []
        for row in self.rows:
            packet = MagicMock()
            packet.sniff_timestamp = str(row['timestamp'])
            packet.length = str(row['frame_length'])
            packet.__contains__.return_value = False
            packets.append(packet)
        capture.__iter__.return_value = iter(packets)
        pyshark = MagicMock()
        pyshark.FileCapture.return_value = capture
        with patch.dict(sys.modules, {'pyshark': pyshark}):
            result = decode_with_pyshark(ROOT / 'HW12_dhcp.pcapng')
        self.assertEqual(len(result), 4)
        loop = pyshark.FileCapture.call_args.kwargs['eventloop']
        self.assertTrue(loop.is_closed())
        capture.close.assert_called_once()

    def test_results_written_to_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            summary = make_outputs(self.rows, out, ROOT / 'HW12_dhcp.pcapng', 'stdlib-test')
            self.assertEqual(summary['total_packets'], 4)
            self.assertEqual(summary['dns_query_count'], 0)
            for name in ('packets.csv', 'dns_queries.csv', 'dhcp_messages.csv',
                         'network_flows.csv', 'summary.json', 'dhcp_timeline.svg'):
                self.assertTrue((out / name).is_file(), name)
            self.assertEqual(len((out / 'dns_queries.csv').read_text().splitlines()), 1)


if __name__ == '__main__':
    unittest.main()
