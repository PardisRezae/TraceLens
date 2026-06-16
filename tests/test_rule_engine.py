import unittest

from backend.parser import load_events
from backend.rule_engine import run_detections
from backend.rules import load_rules


class RuleEngineTests(unittest.TestCase):
    def test_rules_generate_expected_alerts(self):
        alerts = run_detections(load_events(), load_rules())
        rule_ids = {alert.rule_id for alert in alerts}

        self.assertIn("AUTH-001", rule_ids)
        self.assertIn("WEB-001", rule_ids)
        self.assertIn("AWS-001", rule_ids)

    def test_bruteforce_alert_uses_threshold_group(self):
        alerts = run_detections(load_events(), load_rules())
        brute_force = next(alert for alert in alerts if alert.rule_id == "AUTH-001")

        self.assertEqual(brute_force.matched_event_count, 3)
        self.assertEqual(brute_force.evidence["group_by"], "src_ip")
        self.assertEqual(brute_force.evidence["group_value"], "203.0.113.44")


if __name__ == "__main__":
    unittest.main()

