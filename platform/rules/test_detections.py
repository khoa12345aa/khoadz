"""Test các luật trong detections/ bằng dữ liệu giả lập (test_cases_detections.yml) và kiểm tra cấu trúc.

  python -m unittest test_detections
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

import pandas as pd
import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import engine as E  # noqa: E402

CASES = yaml.safe_load((HERE / "test_cases_detections.yml").read_text(encoding="utf-8"))
RULES = E.load_rules(thresholds=None)


def run(rule: E.Rule, rows: list[dict], threshold, ioc=None) -> pd.DataFrame:
    df = pd.DataFrame(rows)
    day = int(df["day"].max())
    return E.alerts(rule, df, (day, day), threshold=threshold, ioc=set(ioc or []))


class TestRules(unittest.TestCase):
    def test_every_rule_has_cases(self):
        self.assertEqual(set(RULES), set(CASES))
        self.assertGreaterEqual(len(RULES), 20)

    def test_match_and_no_match(self):
        for name, c in CASES.items():
            r = RULES[name]
            with self.subTest(rule=name, case="match"):
                self.assertGreater(len(run(r, c["match"], c["threshold"], c.get("ioc"))), 0)
            with self.subTest(rule=name, case="no_match"):
                self.assertEqual(len(run(r, c["no_match"], c["threshold"], c.get("ioc"))), 0)

    def test_threshold_is_respected(self):
        """Cùng dữ liệu match, ngưỡng cao hơn giá trị thì không cảnh báo."""
        for name, c in CASES.items():
            with self.subTest(rule=name):
                a = run(RULES[name], c["match"], c["threshold"], c.get("ioc"))
                self.assertEqual(len(run(RULES[name], c["match"], int(a["value"].max()) + 1, c.get("ioc"))), 0)

    def test_metadata(self):
        for r in RULES.values():
            with self.subTest(rule=r.name):
                self.assertTrue(r.techniques, "needs an ATT&CK technique tag")
                self.assertTrue(r.tactics, "needs an ATT&CK tactic tag")
                self.assertIn(r.level, ("low", "medium", "high", "critical"))
                self.assertIn(r.entity, r.corr["group-by"])
                self.assertIn(r.logsource["product"], ("lanl", "cert"))
                if r.corr["condition"]["gte"] == "auto":
                    self.assertTrue(r.extra["tuning"]["candidates"])

    def test_alert_output_fields(self):
        c = CASES["lanl_password_spray_hourly"]
        a = run(RULES["lanl_password_spray_hourly"], c["match"], c["threshold"])
        self.assertEqual(list(a.columns), ["rule", "day", "entity", "value", "hour", "group"])
        self.assertEqual(json.loads(a["group"][0]), {"source.address": "C1"})

    def test_untuned_threshold_raises(self):
        r = next(r for r in RULES.values() if r.corr["condition"]["gte"] == "auto")
        with self.assertRaises(ValueError):
            E.alerts(r, pd.DataFrame(CASES[r.name]["match"]), (5, 5))

    def test_bad_syntax_rejected(self):
        det = {"selection": {"a|regex": "x"}, "condition": "selection"}
        with self.assertRaises(ValueError):
            E._check_detection("x.yml", det)
        with self.assertRaises(ValueError):
            E._parse_condition("selection or other", {"selection": {}, "other": {}})


if __name__ == "__main__":
    unittest.main()
