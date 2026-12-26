import unittest
from starter.core import analyze_stream, load_fixture, parse_line


class TestLogLensAcceptance(unittest.TestCase):
    def test_combined_and_common_parse(self):
        combined = load_fixture("fixtures/access_combined.log").splitlines()[0]
        common = load_fixture("fixtures/access_common.log").splitlines()[0]

        parsed_combined = parse_line(combined)
        parsed_common = parse_line(common)

        self.assertIsNotNone(parsed_combined)
        self.assertEqual(parsed_combined["ip"], "192.0.2.1")
        self.assertEqual(parsed_combined["method"], "GET")
        self.assertEqual(parsed_combined["target"], "/catalog")
        self.assertEqual(parsed_combined["status"], 200)
        self.assertEqual(parsed_combined["bytes"], 123)
        self.assertEqual(parsed_combined["user_agent"], "TrainingClient/1.0")

        self.assertIsNotNone(parsed_common)
        self.assertEqual(parsed_common["ip"], "192.0.2.1")
        self.assertIsNone(parsed_common["user_agent"])

    def test_malformed_row_counted_without_crash(self):
        lines = load_fixture("fixtures/access_combined.log").splitlines()
        report = analyze_stream(lines)

        self.assertEqual(report["job"]["status"], "completed")
        self.assertEqual(report["job"]["lines_processed"], 37)
        self.assertEqual(report["job"]["malformed_count"], 1)
        self.assertIn("malformed training row", report["malformed_samples"][0])

    def test_encoded_signatures_detected(self):
        lines = load_fixture("fixtures/access_combined.log").splitlines()
        report = analyze_stream(lines)

        attack_types = report["summary"]["attack_types"]
        self.assertEqual(attack_types.get("sqli"), 3)
        self.assertEqual(attack_types.get("xss"), 3)
        self.assertEqual(attack_types.get("traversal"), 3)

    def test_brute_force_demo_threshold(self):
        lines = load_fixture("fixtures/access_combined.log").splitlines()
        report = analyze_stream(lines)

        alerts = report["brute_force_alerts"]
        self.assertGreaterEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "192.0.2.1")
        self.assertEqual(alerts[0]["count"], 3)
        self.assertEqual(alerts[0]["window_seconds"], 60)

    def test_normal_catalog_rows_unflagged(self):
        lines = load_fixture("fixtures/access_combined.log").splitlines()
        report = analyze_stream(lines)

        flagged_targets = [f["target"] for f in report["findings"]]
        self.assertFalse(any(t == "/catalog" for t in flagged_targets))

    def test_fixture_path_traversal_rejected(self):
        with self.assertRaises(ValueError):
            load_fixture("../outside.txt")


if __name__ == "__main__":
    unittest.main()