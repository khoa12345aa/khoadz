"""MTTD: thời gian từ sự kiện red team đầu tiên tới khi hệ thống đưa ra cảnh báo.

Alert chỉ có khi giờ của nó kết thúc, nên thời điểm phát hiện = cuối cửa sổ (win + 1) * 3600.
Hai mức:
  user-ngày  mốc = sự kiện red đầu tiên trong ngày; phát hiện = cửa sổ bị cảnh báo đầu tiên cùng ngày, kết thúc sau mốc
  tài khoản  mốc = sự kiện red đầu tiên của tài khoản trong tập; phát hiện = cửa sổ bị cảnh báo đầu tiên sau mốc, trong tập
Tính cho alert (điểm >= 0.995, hoặc >= 0.99 kèm cặp máy mới dùng NTLM) và hàng đợi Priority.

  python src/soc_times.py      -> reports/soc_times.json, reports/soc_times.md
"""
from __future__ import annotations

import json
import sys

import numpy as np
import pandas as pd

from common import PROC, REPORTS, load_df

ALERT_SCORE, PAIR_SCORE = 0.995, 0.99
SPLIT_DAYS = {"val": (8, 19), "test": (20, 29)}


def delays(flag: pd.DataFrame, red: pd.DataFrame, key: list[str]) -> tuple[list[float], int]:
    """flag: user, win, day của cửa sổ bị cảnh báo. red: mốc t0 theo key. Trả về danh sách độ trễ (giờ) và số mốc."""
    out = []
    f = flag.assign(end=(flag.win + 1) * 3600).sort_values("end")
    for r in red.itertuples(index=False):
        m = (f.user == r.user) & (f.end > r.t0) & (f.end <= r.limit)
        if "day" in key:
            m &= f.day == r.day
        if m.any():
            out.append((f.loc[m, "end"].iloc[0] - r.t0) / 3600)
    return out, len(red)


def stat(v, n):
    return {"detected": len(v), "total": n, "median_hours": round(float(np.median(v)), 2) if v else None,
            "p90_hours": round(float(np.percentile(v, 90)), 2) if v else None}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    s = load_df("scores")[["user", "win", "day", "split", "anomaly_score"]].assign(user=lambda x: x.user.astype(str))
    sig = load_df("pair_signal")
    sig = sig[sig.src == "main"].drop(columns="src").assign(user=lambda x: x.user.astype(str))
    s = s.merge(sig, on=["user", "win"], how="left").fillna({"new_ntlm_pairs": 0})
    pair = s.new_ntlm_pairs > 0
    flags = {"alert": s[(s.anomaly_score >= ALERT_SCORE) | ((s.anomaly_score >= PAIR_SCORE) & pair)],
             "priority": s[(s.anomaly_score >= PAIR_SCORE) & pair]}
    red = load_df("redteam_subset").assign(user=lambda x: x.user.astype(str))
    red["day"] = red.time // 86400
    res, rows = {}, []
    for sp, (a, b) in SPLIT_DAYS.items():
        r = red[red.day.between(a, b)]
        ud = r.groupby(["user", "day"]).time.min().rename("t0").reset_index().assign(limit=lambda x: (x.day + 1) * 86400)
        ac = r.groupby("user").time.min().rename("t0").reset_index().assign(limit=(b + 1) * 86400)
        for name, f in flags.items():
            f = f[f.day.between(a, b)]
            res[f"{sp}_{name}_user_day"] = stat(*delays(f, ud, ["user", "day"]))
            res[f"{sp}_{name}_account"] = stat(*delays(f, ac, ["user"]))
            for lvl in ("user_day", "account"):
                x = res[f"{sp}_{name}_{lvl}"]
                rows.append({"tập": sp, "nguồn": name, "mức": lvl, "phát hiện": f"{x['detected']}/{x['total']}",
                             "MTTD trung vị (giờ)": x["median_hours"], "MTTD p90 (giờ)": x["p90_hours"]})
    (REPORTS / "soc_times.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    t = pd.DataFrame(rows)
    c = list(t.columns)
    md = ["# MTTD (tự sinh bởi soc_times.py)", "", "Phát hiện = cuối giờ của cửa sổ bị cảnh báo đầu tiên sau sự kiện red team đầu tiên.",
          "Test (ngày 20-29) đã từng xem.", "", "| " + " | ".join(c) + " |", "|" + "---|" * len(c)]
    md += ["| " + " | ".join(str(v) for v in r) + " |" for r in t.itertuples(index=False)]
    (REPORTS / "soc_times.md").write_text("\n".join(md), encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
