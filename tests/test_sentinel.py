import io
import unittest
from contextlib import redirect_stdout

from sentinel import (
    DEMO_LOGS,
    DEMO_INDICATORS,
    detect_threats,
    parse_log,
    recommend_response,
    run_soc,
)


class SentinelTests(unittest.TestCase):
    def test_parser_returns_full_valid_ipv4_addresses(self):
        parsed = parse_log("connection from 203.0.113.45 to 192.0.2.10")
        self.assertTrue(parsed["has_ip"])
        self.assertEqual(parsed["ip"], "203.0.113.45")
        self.assertEqual(parsed["ips"], ["203.0.113.45", "192.0.2.10"])
        self.assertTrue(parsed["timestamp"].endswith("Z"))

    def test_parser_rejects_out_of_range_ipv4(self):
        parsed = parse_log("connection from 192.168.1.666")
        self.assertFalse(parsed["has_ip"])
        self.assertEqual(parsed["ip"], "")
        self.assertEqual(parsed["ips"], [])

    def test_indicator_matching_uses_validated_exact_addresses(self):
        valid_log = parse_log("source=203.0.113.45")
        matches = detect_threats(valid_log)
        indicator_alerts = [
            alert for alert in matches if alert["type"] == "Demo Indicator Match"
        ]
        self.assertEqual(len(indicator_alerts), 1)
        self.assertIn("203.0.113.45", indicator_alerts[0]["detail"])

        invalid_log = parse_log("source=203.0.113.450")
        self.assertFalse(
            any(
                alert["type"] == "Demo Indicator Match"
                for alert in detect_threats(invalid_log)
            )
        )

    def test_configured_ip_indicators_are_documentation_addresses(self):
        self.assertTrue(DEMO_INDICATORS["ips"])
        self.assertTrue(
            all(
                ip.startswith(("192.0.2.", "198.51.100.", "203.0.113."))
                for ip in DEMO_INDICATORS["ips"]
            )
        )

    def test_response_function_only_returns_recommendations(self):
        alerts = detect_threats(parse_log("source=203.0.113.45"))
        original_alerts = list(alerts)
        recommendation = recommend_response(alerts)
        self.assertEqual(recommendation["status"], "CRITICAL")
        self.assertTrue(recommendation["actions"])
        self.assertEqual(alerts, original_alerts)

    def test_demo_output_labels_recommendations_as_suggestions(self):
        output = io.StringIO()
        with redirect_stdout(output):
            run_soc(DEMO_LOGS)
        self.assertIn("Suggested next step", output.getvalue())


if __name__ == "__main__":
    unittest.main()
