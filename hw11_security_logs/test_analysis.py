"""Deterministic tests for the provided 38-event sample."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from analyze import analyze, build_frames, dns_review_reason, load_events

BASE = Path(__file__).resolve().parent


class LogAnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = load_events(BASE / 'botsv1.json')
        cls.win, cls.dns = build_frames(cls.events)

    def test_source_has_both_log_types(self):
        self.assertEqual(len(self.events), 38)
        self.assertEqual(len(self.win), 35)
        self.assertEqual(len(self.dns), 3)

    def test_windows_4703_are_reviewed_not_other_codes(self):
        self.assertEqual(int(self.win['requires_review'].sum()), 12)
        self.assertFalse(self.win.loc[self.win['event_code'] == '4656', 'requires_review'].any())

    def test_dns_heuristics(self):
        self.assertEqual(dns_review_reason('google.com'), '')
        self.assertIn('буквенно-цифровая', dns_review_reason('ajd92jd9d.com'))
        self.assertIn('c2/beacon', dns_review_reason('c2.maliciousdomain.com'))
        self.assertEqual(int(self.dns['requires_review'].sum()), 2)

    def test_generated_tables_and_top10(self):
        with TemporaryDirectory() as folder:
            report = analyze(BASE / 'botsv1.json', Path(folder))
            self.assertEqual(report['windows_flagged'], 12)
            self.assertEqual(report['dns_flagged'], 2)
            self.assertEqual(report['top10'], 10)
            contents = (Path(folder) / 'top10_observables.csv').read_text(encoding='utf-8')
            self.assertIn('DNS · c2.maliciousdomain.com', contents)
            self.assertIn('4703 · we9390srv,2', contents)
            self.assertTrue((Path(folder) / 'top10_observables.svg').exists())


if __name__ == '__main__':
    unittest.main()