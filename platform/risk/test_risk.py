"""Kiểm thử điểm rủi ro trên dữ liệu tự tạo (không cần dữ liệu thật).  python -m unittest test_risk"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import risk as R  # noqa: E402


class TestRisk(unittest.TestCase):
    def test_noise_factor(self):
        self.assertEqual(R.noise_factor(1.0), 1.0)
        self.assertEqual(R.noise_factor(0.0), 4.0)      # luật chưa từng kêu ở train: tối đa ×4
        self.assertEqual(R.noise_factor(100.0), 0.2)    # luật rất ồn: tối thiểu ×0,2
        self.assertAlmostEqual(R.noise_factor(4.0), 0.5)

    def test_rule_points_dedup(self):
        rules = {"a": SimpleNamespace(level="high"), "b": SimpleNamespace(level="low")}
        tuned = {"a": {"train_alerts_per_day": 1.0}, "b": {"train_alerts_per_day": 4.0}}
        al = pd.DataFrame({"rule": ["a", "a", "a", "b"], "entity": ["AAA0001"] * 4, "day": [5, 5, 5, 5]})
        rp = R.rule_points(al, rules, tuned, use_noise=True, scale=1.0)
        self.assertEqual(len(rp), 1)
        row = rp.iloc[0]
        self.assertAlmostEqual(row["rule_pts"], 40 * 1.0 + 10 * 0.5)   # luật a lặp 3 lần chỉ tính một lần
        self.assertEqual(row["n_alerts"], 4)
        self.assertEqual(row["rules"], ["a", "b"])
        flat = R.rule_points(al, rules, tuned, use_noise=False, scale=2.0).iloc[0]
        self.assertAlmostEqual(flat["rule_pts"], (40 + 10) * 2)

    def test_ml_points(self):
        ml = pd.DataFrame({"entity": ["x", "y", "z"], "day": [1, 1, 1], "score": [0.5, 0.99, 1.0]})
        mp = R.ml_points(ml, 80, 0.98)
        self.assertEqual(list(mp["ml_pts"].round(6)), [0.0, 40.0, 80.0])

    def test_accumulate_decay(self):
        pts = pd.DataFrame({"entity": ["x", "x"], "day": [1, 3], "pts": [100.0, 10.0]})
        r = R.accumulate(pts, (0, 3), 0.5).set_index("day")["risk"]
        self.assertNotIn(0, r.index)
        self.assertAlmostEqual(r[1], 100)
        self.assertAlmostEqual(r[2], 50)
        self.assertAlmostEqual(r[3], 35)

    def test_queue_and_evaluate(self):
        risk = pd.DataFrame({"entity": ["a", "b", "c", "a", "b"], "day": [1, 1, 1, 2, 2], "risk": [5.0, 9.0, 1.0, 3.0, 2.0]})
        q = R.queue(risk, 2)
        self.assertEqual(list(zip(q["entity"], q["day"], q["rank"])), [("b", 1, 1), ("a", 1, 2), ("a", 2, 1), ("b", 2, 2)])
        ev = R.evaluate(q, {("c", 1), ("a", 2)}, (1, 2))
        self.assertEqual((ev["entities"], ev["bad_entities"], ev["entity_days"], ev["bad_entity_days"]), (1, 2, 1, 2))
        ev2 = R.evaluate(q, {("c", 1)}, (1, 2), extra={("c", 1)})
        self.assertEqual(ev2["entities"], 1)


if __name__ == "__main__":
    unittest.main()
