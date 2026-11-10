"""Khoảng tin cậy 95% của chênh lệch PR-AUC, bootstrap theo user (mọi phương pháp dùng cùng mẫu).

  python src/bootstrap_compare.py --old-scores ../../ueba_v2_backup/processed/scores.parquet
"""
from __future__ import annotations

import argparse
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score as ap

from common import ML_DIR, REPORTS, load_df

PAIRS = [("Bản mới", "score_combined", "Bản trước", "old"), ("Bản mới", "score_combined", "n_events", "n_events"),
         ("IF", "score_if", "ECOD", "score_ecod"), ("Bản mới", "score_combined", "Thống kê", "score_stat")]


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap_ = argparse.ArgumentParser()
    ap_.add_argument("--old-scores", default=str(ML_DIR.parents[1] / "ueba_v2_backup" / "processed" / "scores.parquet"))
    ap_.add_argument("--rounds", type=int, default=400)
    a = ap_.parse_args()
    new = load_df("scores")[["user", "win", "day", "split", "label", "score_combined", "score_if", "score_ecod", "score_stat", "n_events"]]
    old = pd.read_parquet(a.old_scores, columns=["user", "win", "score_combined"]).rename(columns={"score_combined": "old"})
    for d in (new, old):
        d["user"] = d.user.astype(str)
    df = new.merge(old, on=["user", "win"], how="inner")
    rows = []
    for s in ("val", "test"):
        d = df[df.split == s]
        y = (d.label > 0).to_numpy()
        codes, users = pd.factorize(d.user)
        rng, diffs = np.random.default_rng(42), {p: [] for p in PAIRS}
        for _ in range(a.rounds):
            w = rng.multinomial(len(users), np.ones(len(users)) / len(users))[codes].astype(float)
            keep = w > 0
            if y[keep].sum() == 0:
                continue
            for p in PAIRS:
                diffs[p].append(ap(y[keep], d[p[1]].to_numpy()[keep], sample_weight=w[keep])
                                - ap(y[keep], d[p[3]].to_numpy()[keep], sample_weight=w[keep]))
        for p in PAIRS:
            r, pa, pb = np.array(diffs[p]), ap(y, d[p[1]]), ap(y, d[p[3]])
            lo, hi = np.percentile(r, [2.5, 97.5])
            rows.append({"tập": s, "so sánh": f"{p[0]} vs {p[2]}", "PR-AUC A": round(pa, 4), "PR-AUC B": round(pb, 4), "chênh": round(pa - pb, 4),
                         "CI 2,5%": round(lo, 4), "CI 97,5%": round(hi, 4), "phân biệt được": bool(lo > 0 or hi < 0)})
    t = pd.DataFrame(rows)
    cols = list(t.columns)
    text = ["# Bootstrap chênh lệch PR-AUC (tự sinh bởi bootstrap_compare.py)", "", "| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    text += ["| " + " | ".join(str(v) for v in r) + " |" for r in t.itertuples(index=False)]
    (REPORTS / "bootstrap.md").write_text("\n".join(text), encoding="utf-8")
    print(t.to_string(index=False))


if __name__ == "__main__":
    main()
