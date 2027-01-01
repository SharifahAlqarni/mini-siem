import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.append(str(ROOT / "src"))

from detector import detect_brute_force, detect_compromise
from parser import parse_log


def make_events(*times):
    return [{"time": f"Jan 01 {t}", "user": "admin", "ip": "192.0.2.10"} for t in times]


class TestDetector(unittest.TestCase):
    def test_attack_is_detected(self):
        events = make_events("10:00:01", "10:00:05", "10:00:09", "10:00:14", "10:00:20")
        self.assertEqual(len(detect_brute_force(events)), 1)

    def test_few_attempts_are_ignored(self):
        events = make_events("10:00:01", "10:00:05", "10:00:09", "10:00:14")
        self.assertEqual(detect_brute_force(events), [])

    def test_slow_attempts_are_ignored(self):
        events = make_events("10:00:00", "10:05:00", "10:10:00", "10:15:00", "10:20:00")
        self.assertEqual(detect_brute_force(events), [])

    def test_successful_login_is_not_counted(self):
        events = parse_log(ROOT / "sample_logs" / "auth.log")
        self.assertEqual(len(events), 5)

    def test_success_after_failures_is_critical(self):
        failures = make_events("10:00:01", "10:00:05", "10:00:09", "10:00:14", "10:00:20")
        success = make_events("10:00:30")
        self.assertEqual(len(detect_compromise(failures, success)), 1)

    def test_success_after_one_mistake_is_normal(self):
        failures = make_events("10:00:01")
        success = make_events("10:00:30")
        self.assertEqual(detect_compromise(failures, success), [])
        
if __name__ == "__main__":
    unittest.main()