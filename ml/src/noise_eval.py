"""So sánh các cách giảm noise, không dùng nhãn của ngày 30-57.

Tiêu chí chốt trước: chọn cách có ít nhóm mỗi ngày nhất trên ngày 30-44 mà vẫn giữ được ít nhất 90%
số user-ngày có red team trên validation (ngày 8-19). Sau đó đo cách đã chọn đúng một lần trên ngày 45-57.

  python src/noise_eval.py --val-alerts <alerts_val.json>
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import pandas as pd

from common import PROC, REPORTS, load_df

ALERT_SCORE, MIN_RECALL = 0.995, 0.90
DEV, LOCKED = (30, 44), (45, 57)
HIGH = "high"


def groups(al: pd.DataFrame, only_high: bool, group: bool) -> pd.DataFrame:
    """Mỗi dòng là một mục trong hàng đợi của analyst. Gộp theo user-ngày không xoá alert, chỉ hiện chung một dòng."""
    if not group:
        return al[al.priority == HIGH] if only_high else al
    g = al.groupby(["user", "day"]).agg(high=("priority", lambda s: (s == HIGH).any())).reset_index()
    return g[g.high] if only_high else g


LEVERS = {"Hiện tại (không đổi)": (False, False), "Gộp theo user-ngày": (False, True), "Chỉ 'Cần xem ngay'": (True, False), "'Cần xem ngay' + gộp user-ngày": (True, True)}


def val_table(path):
    os.environ.setdefault("ALERTS_INDEX", "alerts-ueba")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform" / "api"))
    import evidence as Ev
    import main as M
    A = json.loads(Path(path).read_text(encoding="utf-8"))
    s = load_df("scores")
    lab = {(str(u), int(w)) for u, w, l in zip(s.user, s.win, s.label) if l > 0}
    rows = []
    import logic as L
    for a in A:
        win = L.window_start(a["timestamp"], M.BASE) // 3600
        rows.append({"user": a["user"], "day": win // 24, "tp": (a["user"], win) in lab, "priority": Ev.fetch_evidence(M.es, M.LOGS, a, M.BASE)["priority"]})
    return pd.DataFrame(rows)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--val-alerts", required=True)
    a = ap.parse_args()
    d = pd.read_parquet(PROC / "scores_noise.parquet")
    d = d[d.anomaly_score >= ALERT_SCORE]
    dev = d[d.day.between(*DEV)]
    val = val_table(a.val_alerts)
    tp_days = val[val.tp].groupby(["user", "day"]).size().reset_index()[["user", "day"]]
    n_days = DEV[1] - DEV[0] + 1
    rows = []
    for name, (only_high, group) in LEVERS.items():
        q = groups(dev, only_high, group)
        kept = val if not only_high else val[val.priority == HIGH]
        hit = tp_days.merge(kept[["user", "day"]].drop_duplicates(), on=["user", "day"]) if only_high else tp_days
        vq = groups(val, only_high, group)
        rows.append({"cách": name, "mục/ngày (30-44)": round(len(q) / n_days, 1), "user (30-44)": q.user.nunique(), "mục trên validation": len(vq),
                     "giữ user-ngày red (validation)": round(len(hit) / len(tp_days), 3)})
    t = pd.DataFrame(rows)
    ok = t[t["giữ user-ngày red (validation)"] >= MIN_RECALL]
    best = ok.sort_values("mục/ngày (30-44)").iloc[0]["cách"]
    only_high, group = LEVERS[best]
    locked = d[d.day.between(*LOCKED)]
    nd = LOCKED[1] - LOCKED[0] + 1
    res = pd.DataFrame([{"cách": n, "mục/ngày (45-57)": round(len(groups(locked, *LEVERS[n])) / nd, 1)} for n in ("Hiện tại (không đổi)", best)]).drop_duplicates("cách")
    by_day = groups(locked, only_high, group).groupby("day").size().to_dict()

    def md(x):
        c = list(x.columns)
        return "\n".join(["| " + " | ".join(c) + " |", "|" + "---|" * len(c)] + ["| " + " | ".join(str(v) for v in r) + " |" for r in x.itertuples(index=False)])

    text = ["# Giảm noise trên ngày 30-57 (tự sinh bởi noise_eval.py)", "", f"Không có nhãn red team ở ngày 30-57. Mẫu gồm user đã có và 5% user mới. Validation dùng {len(tp_days)} user-ngày có red team.", "",
            "## Chọn trên ngày 30-44", md(t), "", f"Cách được chọn: **{best}**", "", "## Đo một lần trên ngày 45-57", md(res), "", f"Theo ngày: {by_day}"]
    (REPORTS / "noise.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
