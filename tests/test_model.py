"""Tests for the learned bypass table. Run: python3 -m unittest discover tests"""
import datetime as dt
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scamcast import model  # noqa: E402

D = dt.date


def alert(i, day, *parts):
    return {"id": f"T{i}", "date": day, "parts": frozenset(parts), "seed": False}


class TestLearnBypass(unittest.TestCase):
    def setUp(self):
        cm = D(2025, 6, 1)
        self.cms = [{"id": "C1", "date": cm, "points": ["bank_rails"]}]
        before = [alert(i, cm - dt.timedelta(days=30 * (i + 1)), "pretext:loan", "money:transfer") for i in range(6)]
        after = [alert(10 + i, cm + dt.timedelta(days=30 * (i + 1)), "pretext:loan", "money:gift_card",
                       "money:transfer") for i in range(6)]
        # a part that rises everywhere but is not money-related stays below the bar on its own
        self.alerts = before + after

    def test_rise_is_learned_and_leak_free(self):
        t = model.learn_bypass(D(2026, 6, 1), self.alerts, self.cms, [])
        st = t["bank_rails"]["money:gift_card"]
        self.assertEqual((st["rises"], st["checks"]), (1, 1))
        self.assertGreater(st["mean"], 0.67)              # hand-table prior 0.67, pushed up
        flat = t["bank_rails"].get("money:transfer")
        self.assertTrue(flat is None or flat["rises"] == 0)
        # with a cutoff before enough "after" data exists, the countermeasure is not used
        t_early = model.learn_bypass(D(2025, 7, 1), self.alerts, self.cms, [])
        self.assertEqual(t_early["bank_rails"]["money:gift_card"]["checks"], 0)

    def test_discovered_part_needs_two_checks(self):
        t = model.learn_bypass(D(2026, 6, 1), self.alerts, self.cms, [])
        found = [p for p, st in t["bank_rails"].items()
                 if not st["hand"] and st["mean"] >= model.INCLUDE_AT and st["checks"] >= model.MIN_CHECKS_NEW]
        self.assertEqual(found, [])                        # one countermeasure is never enough to add a route


if __name__ == "__main__":
    unittest.main()
