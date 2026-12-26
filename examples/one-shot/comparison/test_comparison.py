import json
from pathlib import Path
import unittest

from report import conforms, report


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = Path(__file__).with_name("pilot.jsonl")
        cls.rows = [json.loads(line) for line in data.read_text().splitlines()]

    def test_missing_or_duplicate_trials(self):
        for rows in (self.rows[:-1], self.rows[:-1] + self.rows[:1]):
            with self.assertRaises(ValueError):
                report(rows)

    def test_false_release(self):
        for guest in ("linux", "aurora"):
            row = next(r for r in self.rows if r["guest"] == guest and r["case"] == "control")
            self.assertTrue(conforms(row))
            self.assertFalse(conforms(dict(row, released="HEALTHY")))
            self.assertFalse(conforms(dict(row, eof=False)))

    def test_release_requires_complete_evidence(self):
        for guest in ("linux", "aurora"):
            row = next(r for r in self.rows if r["guest"] == guest and r["case"] == "healthy")
            self.assertTrue(conforms(row))
            for change in (dict(T2_bytes=row["T2_bytes"] - 4096), dict(exit=1),
                           dict(T2=[0, 1, 0, 0, 0]), dict(connections=2),
                           dict(T1=[0, 0, 0, 0, 0]), dict(decision="DENIED")):
                self.assertFalse(conforms(dict(row, **change)))


if __name__ == "__main__":
    unittest.main()
