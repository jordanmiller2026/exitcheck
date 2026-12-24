"""Unit tests. No network: providers are exercised with canned payloads."""

import unittest
from unittest import mock

from exitcheck import providers
from exitcheck.cli import format_report, main
from exitcheck.scoring import Report, score_report


def clean_residential() -> Report:
    return Report(
        ip="203.0.113.7",
        country="Japan",
        city="Osaka",
        isp="Example Broadband",
        asn="AS64500",
        is_residential=True,
        is_hosting=False,
        is_proxy=False,
        is_mobile=False,
        reverse_dns="host.example.jp",
        latency_ms=42.0,
    )


class ScoringTests(unittest.TestCase):
    def test_clean_residential_scores_100(self):
        score, reasons = score_report(clean_residential())
        self.assertEqual(score, 100)
        self.assertEqual(clean_residential().verdict, "clean")
        self.assertIn("no negative signals", reasons[0])

    def test_proxy_and_hosting_are_heavily_penalised(self):
        report = clean_residential()
        report.is_proxy = True
        report.is_hosting = True
        report.is_residential = False
        score, reasons = score_report(report)
        self.assertEqual(score, 20)
        self.assertEqual(report.verdict, "poor")
        self.assertTrue(any("proxy" in r for r in reasons))

    def test_dnsbl_and_latency_penalties_stack_but_floor_at_zero(self):
        report = clean_residential()
        report.dnsbl_hits = ["a.example", "b.example", "c.example"]
        report.latency_ms = 1500.0
        report.reverse_dns = ""
        score, _ = score_report(report)
        self.assertEqual(score, 100 - 30 - 10 - 5)

    def test_to_dict_is_json_ready(self):
        data = clean_residential().to_dict()
        self.assertEqual(data["score"], 100)
        self.assertEqual(data["verdict"], "clean")


class ProviderTests(unittest.TestCase):
    def test_validate_ip_rejects_garbage(self):
        with self.assertRaises(ValueError):
            providers.validate_ip("not-an-ip")
        self.assertEqual(providers.validate_ip(" 203.0.113.7 "), "203.0.113.7")

    def test_ip_api_enrichment_maps_flags(self):
        payload = {
            "status": "success",
            "country": "Japan",
            "city": "Osaka",
            "isp": "Example Broadband",
            "as": "AS64500 Example",
            "proxy": False,
            "hosting": False,
            "mobile": False,
        }
        report = Report(ip="203.0.113.7")
        with mock.patch.object(providers, "_get_json", return_value=payload):
            providers.enrich_ip_api(report)
        self.assertTrue(report.is_residential)
        self.assertFalse(report.is_hosting)
        self.assertEqual(report.sources, ["ip-api.com"])

    def test_ip_api_failure_is_recorded_not_raised(self):
        report = Report(ip="203.0.113.7")
        with mock.patch.object(providers, "_get_json", side_effect=OSError("boom")):
            providers.enrich_ip_api(report)
        self.assertEqual(len(report.errors), 1)
        self.assertIsNone(report.is_hosting)

    def test_dnsbl_hit_detection(self):
        report = Report(ip="203.0.113.7")
        with mock.patch(
            "exitcheck.providers.socket.gethostbyname", return_value="127.0.0.2"
        ):
            providers.check_dnsbl(report)
        self.assertEqual(len(report.dnsbl_hits), len(providers.DNSBLS))


class CliTests(unittest.TestCase):
    def test_format_report_mentions_score(self):
        text = format_report(clean_residential())
        self.assertIn("203.0.113.7", text)
        self.assertIn("100/100", text)

    def test_invalid_ip_exits_2(self):
        self.assertEqual(main(["999.1.1.1"]), 2)

    def test_min_score_gate(self):
        with mock.patch(
            "exitcheck.cli.check_ip", return_value=clean_residential()
        ):
            self.assertEqual(main(["203.0.113.7", "--min-score", "90"]), 0)
            self.assertEqual(main(["203.0.113.7", "--min-score", "101"]), 1)


if __name__ == "__main__":
    unittest.main()
