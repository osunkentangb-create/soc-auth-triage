import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from detect import detect, read_events


class DetectionTests(unittest.TestCase):
    def test_fixture_and_evidence(self):
        path = Path(__file__).resolve().parents[1] / "data/authentication.csv"
        alerts = detect(read_events(path), 5, timedelta(minutes=5))
        self.assertEqual(
            [(a["rule"], a["user"], a["evidence"]) for a in alerts],
            [
                ("AUTH-01", "alex", ["E03", "E04", "E05", "E06", "E07"]),
                ("AUTH-02", "alex", ["E03", "E04", "E05", "E06", "E07", "E08"]),
                ("AUTH-01", "ren", ["E10", "E11", "E12", "E13", "E14"]),
            ],
        )

    def test_inclusive_window_and_grouping(self):
        start = datetime(2026, 12, 1, tzinfo=timezone.utc)
        events = [
            (start, "one", "a", "192.0.2.1", "failure"),
            (start, "two", "b", "192.0.2.1", "failure"),
            (start, "three", "a", "192.0.2.2", "failure"),
            (start + timedelta(minutes=5), "four", "a", "192.0.2.1", "failure"),
            (start + timedelta(minutes=5, seconds=1), "five", "a", "192.0.2.1", "success"),
        ]
        alerts = detect(events, 2, timedelta(minutes=5))
        self.assertEqual([a["evidence"] for a in alerts], [["one", "four"]])
