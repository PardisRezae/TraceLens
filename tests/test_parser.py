import unittest

from backend.parser import load_events, parse_key_value_log


class ParserTests(unittest.TestCase):
    def test_parse_key_value_log_extracts_event_fields(self):
        line = "2026-05-23T21:04:11Z host=web01 service=sshd event=login_failed user=alice src_ip=203.0.113.44"
        event = parse_key_value_log(line, "auth")

        self.assertEqual(event.source, "auth")
        self.assertEqual(event.event_type, "login_failed")
        self.assertEqual(event.get("user"), "alice")
        self.assertEqual(event.get("src_ip"), "203.0.113.44")

    def test_load_events_reads_all_sample_files(self):
        events = load_events()

        self.assertGreaterEqual(len(events), 10)
        self.assertEqual(events, sorted(events, key=lambda event: event.timestamp))


if __name__ == "__main__":
    unittest.main()

