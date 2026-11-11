"""Chọn ngưỡng ML cho hàng đợi Priority: điểm ML >= t và có cặp máy mới dùng NTLM thành công.

Tiêu chí chốt trước: chọn t bắt được nhiều user-ngày red team nhất trên validation (ngày 8-19)
với điều kiện ngày 30-44 không quá MAX_PER_DAY mục mỗi ngày sau khi gộp user-ngày.
Sau đó báo cáo ngày 45-57 (lần dùng thứ hai) và test 20-29 (đã từng xem).

  python src/pair_eval.py        -> reports/pair_signal.md, data/processed/pair_signal.parquet
"""
from __future__ import annotations

import sys

import numpy as np
import pandas as pd

from common import PROC, REPORTS, load_df
from noise_load import BUCKETS, ROOT
from pair_signal import new_ntlm_pairs

GRID = [0.0, 0.5, 0.8, 0.9, 0.95, 0.98, 0.99, 0.995]
MAX_PER_DAY = 10
CURRENT = 0.995


def signal_table() -> pd.DataFrame:
    """Tín hiệu cho mẫu chính (ngày 0-29) và mẫu đo noise (ngày 0-57), mỗi user tính trên toàn bộ lịch sử của mình."""
    parts = []
    ev = load_df("auth_subset")
    parts.append(new_ntlm_pairs(ev[~ev.is_machine.to_numpy()]).assign(src="main"))
    del ev
    for b in range(BUCKETS):
        parts.append(new_ntlm_pairs(pd.read_parquet(ROOT / f"bucket={b}", columns=["user", "src_comp", "dst_comp", "time", "auth_type", "success"])).assign(src="noise"))
    return pd.concat(parts, ignore_index=True)


def groups(df, t):
    q = df[(df.anomaly_score >= t) & (df.new_ntlm_pairs > 0)]
    return q[["user", "day"]].drop_duplicates()


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    sig = signal_table()
    sig.to_parquet(PROC / "pair_signal.parquet", index=False)
    s = load_df("scores")[["split", "user", "win", "day", "label", "anomaly_score"]]
    s["user"] = s.user.astype(str)
    s = s.merge(sig[sig.src == "main"].drop(columns="src"), on=["user", "win"], how="left").fillna({"new_ntlm_pairs": 0})
    n = pd.read_parquet(PROC / "scores_noise.parquet", columns=["user", "win", "day", "anomaly_score"])
    n = n.merge(sig[sig.src == "noise"].drop(columns="src"), on=["user", "win"], how="left").fillna({"new_ntlm_pairs": 0})
    val, test = s[s.split == "val"], s[s.split == "test"]
    dev, hold = n[n.day.between(30, 44)], n[n.day.between(45, 57)]
    red_days = val[val.label > 0][["user", "day"]].drop_duplicates()
    rows = []
    for t in GRID:
        got = red_days.merge(groups(val, t), on=["user", "day"])
        rows.append({"t": t, "user-ngày red bắt được (val)": f"{len(got)}/{len(red_days)}", "recall": round(len(got) / len(red_days), 3),
                     "mục/ngày (val)": round(len(groups(val, t)) / 12, 1), "mục/ngày (30-44)": round(len(groups(dev, t)) / 15, 1)})
    tab = pd.DataFrame(rows)
    ok = tab[tab["mục/ngày (30-44)"] <= MAX_PER_DAY]
    best = float(ok.sort_values(["recall", "t"], ascending=[False, False]).iloc[0]["t"])
    chosen = {"t": best}
    for name, d, days in (("45-57 (lần dùng thứ hai)", hold, 13), ("test 20-29 (đã từng xem)", test, 10)):
        for t in (CURRENT, best):
            g = groups(d, t)
            r = {"tập": name, "t": t, "mục/ngày": round(len(g) / days, 1)}
            if "test" in name:
                rd = d[d.label > 0][["user", "day"]].drop_duplicates()
                r["user-ngày red bắt được"] = f"{len(rd.merge(g, on=['user', 'day']))}/{len(rd)}"
            chosen.setdefault("rows", []).append(r)
    by = pd.DataFrame(chosen["rows"]).drop_duplicates()
    sig_any = (val.new_ntlm_pairs > 0).mean()

    def md(x):
        c = list(x.columns)
        return "\n".join(["| " + " | ".join(c) + " |", "|" + "---|" * len(c)] + ["| " + " | ".join(str(v) for v in r) + " |" for r in x.fillna("").itertuples(index=False)])

    text = ["# Hàng đợi theo cặp máy mới dùng NTLM (tự sinh bởi pair_eval.py)", "",
            f"Mục = nhóm user-ngày có cửa sổ điểm ML >= t và có cặp máy mới dùng NTLM thành công. t = 0 là luật chạy độc lập với ML. "
            f"Hiện tại t = {CURRENT}. Tỉ lệ cửa sổ validation có tín hiệu: {sig_any:.2%}.", "",
            f"## Chọn trên validation và ngày 30-44 (giới hạn {MAX_PER_DAY} mục/ngày)", md(tab), "", f"t được chọn: **{best}**", "",
            "## Báo cáo sau khi chọn", md(by)]
    (REPORTS / "pair_signal.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
