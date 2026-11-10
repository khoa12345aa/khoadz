"""Kiểm thử rule: python platform/rules/test_rules.py (dùng Python trong ml/.venv)."""
import json
import sys
import unittest
from pathlib import Path

import pandas as pd
import yaml

HERE = Path(__file__).resolve().parent
ML_SRC = HERE.parents[1] / "ml" / "src"
sys.path[:0] = [str(HERE), str(ML_SRC)]

from rules import RULES  # noqa: E402  (ml/src/rules.py)
from sigma_eval import evaluate, load_rules  # noqa: E402

SCORES = ML_SRC.parent / "data" / "processed" / "scores.parquet"  # có cột dev_* mà rule cần
YAML_RULES = load_rules(HERE)
CASES = yaml.safe_load((HERE / "test_cases.yml").read_text(encoding="utf-8"))


class TestRules(unittest.TestCase):
    def test_same_rule_set(self):
        self.assertEqual(set(YAML_RULES), set(RULES))
        self.assertEqual(set(CASES), set(RULES))

    def test_cases(self):
        for name, case in CASES.items():
            for expected, key in ((True, "match"), (False, "no_match")):
                for window in case[key]:
                    with self.subTest(rule=name, window=window):
                        hit = evaluate(YAML_RULES[name], pd.DataFrame([window])).iloc[0]
                        self.assertEqual(bool(hit), expected)

    def test_weight_and_behavior_match_ml(self):
        behaviors = json.loads((ML_SRC / "mitre_mapping.json").read_text(encoding="utf-8"))["behaviors"]
        for name, (_, weight, behavior) in RULES.items():
            with self.subTest(rule=name):
                self.assertEqual(YAML_RULES[name]["ueba"], {"weight": weight, "behavior": behavior})
                self.assertIn(behavior, behaviors)

    @unittest.skipUnless(SCORES.exists(), "chưa có scores.parquet")
    def test_same_hits_as_ml_on_real_features(self):
        df = pd.read_parquet(SCORES)
        for name, (cond, _, _) in RULES.items():
            with self.subTest(rule=name):
                self.assertTrue((evaluate(YAML_RULES[name], df).astype(bool) == cond(df).astype(bool)).all())


if __name__ == "__main__":
    unittest.main(verbosity=2)
