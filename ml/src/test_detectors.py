"""Kiểm thử độ hiếm và ECOD: python src/test_detectors.py (dùng Python trong ml/.venv)."""
import unittest

import numpy as np
import pandas as pd

from models import ECODModel
from rarity import rarity_table

H = 3600
NONE = pd.DataFrame({"user": [], "win": []})


def ev(rows):
    return pd.DataFrame(rows, columns=["user", "src_comp", "dst_comp", "time"])


class TestRarity(unittest.TestCase):
    def test_first_use_is_fully_rare_and_uses_only_the_past(self):
        t = rarity_table(ev([("U", "A", "B", 0), ("U", "A", "B", H)]), NONE)
        self.assertEqual(t.loc[("U", 0), "rare_dst_max"], 1.0)
        self.assertEqual(t.loc[("U", 0), "n_rare_dst"], 1)
        self.assertLess(t.loc[("U", 1), "rare_dst_max"], 1.0)

    def test_count_halves_after_seven_days(self):
        rows = [("U", "A", "B", 0)] * 4 + [("U", "A", "B", 168 * H)]
        t = rarity_table(ev(rows), NONE)
        self.assertAlmostEqual(t.loc[("U", 168), "rare_dst_max"], 1 / (1 + 2))

    def test_local_logons_are_ignored(self):
        t = rarity_table(ev([("U", "A", "A", 0), ("U", "A", "B", H)]), NONE)
        self.assertNotIn(("U", 0), t.index)

    def test_flagged_window_is_scored_but_not_learned(self):
        rows = [("U", "A", "B", 0), ("U", "A", "B", H)]
        t = rarity_table(ev(rows), pd.DataFrame({"user": ["U"], "win": [0]}))
        self.assertEqual(t.loc[("U", 0), "rare_dst_max"], 1.0)
        self.assertEqual(t.loc[("U", 1), "rare_dst_max"], 1.0)

    def test_users_and_hosts_do_not_mix(self):
        t = rarity_table(ev([("U", "A", "B", 0), ("V", "A", "B", H), ("U", "A", "C", 2 * H)]), NONE)
        self.assertEqual(t.loc[("V", 1), "rare_dst_max"], 1.0)
        self.assertEqual(t.loc[("U", 2), "rare_dst_max"], 1.0)

    def test_src_side(self):
        t = rarity_table(ev([("U", "A", "B", 0), ("U", "A", "C", H), ("U", "D", "C", 2 * H)]), NONE)
        self.assertLess(t.loc[("U", 1), "rare_src_max"], 1.0)
        self.assertEqual(t.loc[("U", 2), "rare_src_max"], 1.0)


class TestECOD(unittest.TestCase):
    def setUp(self):
        self.X = np.random.default_rng(0).normal(size=(5000, 4))

    def test_outlier_scores_above_typical(self):
        m = ECODModel().fit(self.X)
        s = m.score(np.array([[0, 0, 0, 0], [6, 6, 6, 6]], dtype=float))
        self.assertGreater(s[1], s[0])

    def test_two_sided_catches_low_outlier(self):
        m = ECODModel().fit(self.X)
        s = m.score(np.array([[0, 0, 0, 0], [-6, -6, -6, -6]], dtype=float))
        self.assertGreater(s[1], s[0])

    def test_more_rare_features_score_higher(self):
        m = ECODModel().fit(self.X)
        s = m.score(np.array([[5, 0, 0, 0], [5, 5, 5, 5]], dtype=float))
        self.assertGreater(s[1], s[0])

    def test_never_infinite(self):
        s = ECODModel().fit(self.X).score(np.full((1, 4), 1e6))
        self.assertTrue(np.isfinite(s).all())


if __name__ == "__main__":
    unittest.main(verbosity=1)
