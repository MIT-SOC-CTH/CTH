import unittest
from datetime import datetime, timedelta, timezone
from scripts.agentic_ai.crossref_due import due, FIRST_FETCH_NOT_BEFORE

class CrossrefCooldownTests(unittest.TestCase):
    def test_first_run_respects_rollout_and_then_is_due(self):
        self.assertFalse(due(None, FIRST_FETCH_NOT_BEFORE-timedelta(seconds=1)))
        self.assertTrue(due(None, FIRST_FETCH_NOT_BEFORE))

    def test_no_more_than_hourly_after_any_attempt(self):
        previous = {"schema_version": 1, "completed_at": FIRST_FETCH_NOT_BEFORE.isoformat(), "passed": False}
        self.assertFalse(due(previous, FIRST_FETCH_NOT_BEFORE+timedelta(minutes=59)))
        self.assertTrue(due(previous, FIRST_FETCH_NOT_BEFORE+timedelta(hours=1)))

    def test_future_and_unknown_schema_fail_closed(self):
        with self.assertRaises(ValueError):
            due({"schema_version": 1, "completed_at": (FIRST_FETCH_NOT_BEFORE+timedelta(hours=1)).isoformat()}, FIRST_FETCH_NOT_BEFORE)
        with self.assertRaises(ValueError):
            due({"schema_version": 2}, FIRST_FETCH_NOT_BEFORE)
